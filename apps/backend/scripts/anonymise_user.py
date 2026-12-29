# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Operator command: carry out an approved user anonymisation (ER32).

Run inside the backend container, as the database owner::

    docker-compose -f docker-compose.yml exec -T \\
      -e DATABASE_URL_OWNER="$(grep ^DATABASE_URL_OWNER= .env | cut -d= -f2-)" \\
      -e SUBJECT_USER_ID=... \\
      -e CONFIRM=yes \\
      backend python -m scripts.anonymise_user

Why this is a command and not a button
--------------------------------------
The scrub reaches inside ``audit_logs``, which is append-only, through a
``SECURITY DEFINER`` function that only the table's owner may execute. The
application role deliberately does not hold that grant: a compromised
application must not be able to edit the record of what it did. So the last
step is taken by a person with owner credentials, on a server, on purpose.

That has a consequence the operator has to own. Approval happens in the
product and execution happens here, so between the two the request sits done
in everybody's mind and undone in fact. ``GET
/v1/user-anonymisation/awaiting-execution`` and the admin screen exist to make
that gap visible; this command is what closes it, and nothing closes it
automatically.

What it does, and what it cannot
--------------------------------
Erased: the account's email and name, its password and second factor (secret
and recovery codes), its OAuth links (which carry the provider's own copy of
the address), its sessions and reset tokens, its saved searches, its counts of
failed sign-ins, its in-app notifications, the ip and user_agent on its audit
rows (the ones that name it as the actor, and the ones that name nobody and are
about its own sign-up, sessions, provider links and password resets), and the
client_ip and user_agent on its report downloads. A personal team named or
described after the person is renamed. ``services.user_data_inventory`` lists
every column with its answer, and tests hold this command to it.

Retained, and stated rather than hidden: the audit rows themselves, including
their ``diff``. A diff records what a change contained, and rows written
before this version can hold the old address inside one. The trigger exception
this command relies on forbids touching ``diff`` at all, which is deliberate:
an exception wide enough to rewrite diffs would end the immutability of the
audit trail. The processing procedure documents this, because an erasure that
quietly leaves an address behind while reporting success is worse than one
that says what it kept.

Accounts that are already anonymised
------------------------------------
One run, as the database owner, clears the second factor, notifications and
download client details of every such account::

    docker-compose -f docker-compose.yml exec -T \\
      -e DATABASE_URL_OWNER="$(grep ^DATABASE_URL_OWNER= .env | cut -d= -f2-)" \\
      -e CLEAN_ALREADY_ANONYMISED=yes \\
      -e CONFIRM=yes \\
      backend python -m scripts.anonymise_user

It needs no new approval because it completes an erasure two people already
approved, so it checks that this is what it is looking at: an ``executed``
request with the audit record of being opened and approved, and an account
that is deactivated and carries the placeholder address. The request row alone
would not do, since the application can write one. See
:func:`clean_already_anonymised`.

It does not touch audit rows. The database clears those only under an
``approved`` request, so for an account anonymised by an earlier version open a
new request, have it approved, and run the command with ``SUBJECT_USER_ID``.

Requests approved before an upgrade that erases more
----------------------------------------------------
Refused, with nothing changed: the approval was given for less. Cancel the
request, open a new one, have it approved and run the command again. A request
that was still undecided at the upgrade is approved as usual.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import uuid
from collections import Counter
from dataclasses import dataclass, field

import structlog
from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import aliased

from core.database_url import DatabaseUrlError, database_url_from
from core.db_errors import ENGINE_OPTIONS
from core.security import set_password
from models import Membership, Organization, Team, User
from models.auth import PasswordResetToken, RefreshToken, UserRecoveryCode
from models.notification import Notification
from models.oauth_identity import OAuthIdentity
from models.report_download import ReportDownload
from models.saved_search import SavedSearch
from models.sign_in_failure import SignInFailureCount
from models.user_anonymisation_request import (
    ANONYMISATION_EXECUTED,
    ANONYMISATION_SCOPE,
    UserAnonymisationRequest,
)
from services.oauth_service import personal_team_name
from services.user_anonymisation_service import (
    approved_request_for,
    corroborating_audit_actions,
    mark_executed,
)

log = structlog.get_logger("scripts.anonymise_user")

#: Written into ``users.email``. Unique per subject so the column's unique
#: constraint still holds, and shaped so nobody mistakes it for an address
#: somebody might try to contact.
def _tombstone_email(user_id: uuid.UUID) -> str:
    return f"anonymised-{user_id.hex}@invalid"


def _database_url() -> str:
    """Owner credentials, under the name this deployment already uses for them.

    ``DATABASE_URL_OWNER`` is what ``install.sh`` writes for the DDL role, and
    ``docker-compose.yml`` deliberately does not pass it into the runtime
    containers, so a runtime compromise cannot reach it. Introducing a second
    variable for the same credential would have been a second thing to keep out
    of those containers.

    Falling back to ``DATABASE_URL`` covers two different deployments and it
    is worth being exact about which:

    - **Role-separated (L1).** ``DATABASE_URL`` is the application role, which
      holds no EXECUTE on the scrub function, so running without the owner
      credential is refused by Postgres rather than half-done. Everything here
      is one transaction, so a refusal leaves nothing behind.
    - **Single-role.** ``DATABASE_URL_APP`` and ``DATABASE_URL_OWNER`` both
      fall back to ``DATABASE_URL`` (``.env.example``), the runtime role IS the
      table owner, and the command simply succeeds. It also means the
      protections around this operation are not in force on that deployment:
      the trigger's owner-membership check is trivially true for the
      application, and the owner's implicit EXECUTE survives the REVOKE, so
      the running portal can call the scrub function itself. The two-person
      request is still enforced by the function, but the boundary that keeps a
      compromised runtime away from the audit trail is not there.

    The guarantees this command's docstring describes are the role-separated
    ones. See the admin guide for what a single-role install does and does not
    get.
    """
    return database_url_from("DATABASE_URL_OWNER") or database_url_from("DATABASE_URL")


#: A second handle on ``memberships`` so the "only member" subquery can count
#: rows in the same table the outer query has already joined.
_other_members = aliased(Membership)


#: What the audit log must hold for a request opened and approved in the portal.
_REQUEST_ACTIONS = {"create", "update"}

#: Why :func:`clean_already_anonymised` passed over an account.
NOT_ANONYMISED = "the account is active or does not carry the placeholder address"
NOT_CORROBORATED = (
    "no executed request has an audit record of being opened and approved through the portal"
)


async def _erase_repeatable(session: AsyncSession, *, subject_id: uuid.UUID) -> dict[str, int]:
    """The steps that are also run over already anonymised accounts.

    Each one touches only this person's own rows and matches nothing the
    second time, so a repeat reports zero. ``repeatable`` in
    ``services.user_data_inventory`` marks the same columns.
    """
    counts: dict[str, int] = {}
    # The rows stay, as the audit rows do: who took which report is the
    # organization's record, and the address it was taken from is not.
    counts["report_downloads_cleared"] = (
        await session.execute(
            update(ReportDownload)
            .where(ReportDownload.user_id == subject_id)
            .where(
                or_(ReportDownload.client_ip.is_not(None), ReportDownload.user_agent.is_not(None))
            )
            .values(client_ip=None, user_agent=None)
        )
    ).rowcount
    counts["user_recovery_codes"] = (
        await session.execute(
            delete(UserRecoveryCode).where(UserRecoveryCode.user_id == subject_id)
        )
    ).rowcount
    counts["mfa_cleared"] = (
        await session.execute(
            update(User)
            .where(User.id == subject_id)
            .where(
                or_(
                    User.mfa_enabled.is_(True),
                    User.mfa_secret_encrypted.is_not(None),
                    User.mfa_last_counter.is_not(None),
                )
            )
            .values(mfa_enabled=False, mfa_secret_encrypted=None, mfa_last_counter=None)
        )
    ).rowcount
    # Their own inbox only, which nobody else can open. A notification can
    # name a code host account, and for an administrator that can be their own.
    counts["notifications"] = (
        await session.execute(delete(Notification).where(Notification.user_id == subject_id))
    ).rowcount
    return counts


async def _record_erasure(
    session: AsyncSession,
    *,
    subject_id: uuid.UUID,
    request: UserAnonymisationRequest,
    counts: dict[str, int],
    already_anonymised: bool = False,
) -> None:
    """The audit row of one run: ids and counts, no values at all."""
    diff: dict[str, object] = {
        "request_id": str(request.id),
        "requested_by_user_id": str(request.requested_by_user_id),
        "approved_by_user_id": str(request.approved_by_user_id),
        "counts": counts,
    }
    if already_anonymised:
        diff["already_anonymised"] = True
    await session.execute(
        text(
            "INSERT INTO audit_logs "
            "(actor_user_id, action, target_table, target_id, diff) "
            "VALUES (NULL, 'anonymise', 'users', :target, CAST(:diff AS jsonb))"
        ),
        # ``actor_user_id`` is NULL because the actor is an operator at a
        # shell, not a user of the portal. The request row names the two
        # people who authorised it and this points at that row.
        {"target": str(subject_id), "diff": json.dumps(diff)},
    )


async def anonymise(session: AsyncSession, *, subject_id: uuid.UUID) -> dict[str, int]:
    """Erase what can be erased, in one transaction. Returns counts, not values."""
    request = await approved_request_for(session, subject_user_id=subject_id)
    if request is None:
        raise SystemExit(
            f"no approved anonymisation request for {subject_id}. "
            "Two super admins must open and approve one first; this command "
            "does not create its own authority."
        )

    # The request row says two people agreed. The row alone does not prove it:
    # the application role can INSERT and UPDATE this table, so anything that
    # reaches SQL through the running portal can write "approved" without any
    # person deciding, and it looks identical on the backlog. Requests made
    # through the API leave a create and an update in the append-only audit
    # log; a conjured one leaves neither.
    #
    # This is a corroboration, not a proof, and refusing here is the right
    # response to its absence: the operator can still go and ask the two
    # people named on the backlog, and if they did agree, the fix is to make
    # the request through the product.
    actions = await corroborating_audit_actions(session, request_id=request.id)
    missing = _REQUEST_ACTIONS - actions
    if missing:
        raise SystemExit(
            f"request {request.id} has no audit record of being "
            f"{'opened' if 'create' in missing else 'approved'} through the "
            "portal (audit actions found: "
            f"{sorted(actions) or 'none'}). A request written directly to the "
            "database looks like this. Refusing: confirm with the requester "
            f"({request.requested_by_user_id}) and the approver "
            f"({request.approved_by_user_id}) before going further."
        )

    # The database refuses this too, in audit_logs_scrub_pii, further down.
    if request.approved_scope != ANONYMISATION_SCOPE:
        raise SystemExit(
            f"request {request.id} was approved before an upgrade that changed what "
            "this command erases, so the approval does not cover it. Nothing was "
            "changed. Cancel the request "
            f"(DELETE /v1/user-anonymisation/{request.id}), open a new one, have it "
            "approved, and run this command again."
        )

    # The account before anything that hangs off it, the order every sign-in and
    # reset path locks in. Taking it last could deadlock with one of them, and
    # the failed sign-ins below could be saved again after they are deleted.
    user = await session.get(User, subject_id, with_for_update=True)
    if user is None:
        raise SystemExit(f"no such user: {subject_id}")

    counts: dict[str, int] = {}

    # Sessions first. Everything after this point changes what the account is,
    # and a live refresh token would let the old session keep acting as it.
    counts["refresh_tokens"] = (
        await session.execute(
            delete(RefreshToken).where(RefreshToken.user_id == subject_id)
        )
    ).rowcount
    counts["password_reset_tokens"] = (
        await session.execute(
            delete(PasswordResetToken).where(PasswordResetToken.user_id == subject_id)
        )
    ).rowcount
    counts["oauth_identities"] = (
        await session.execute(
            delete(OAuthIdentity).where(OAuthIdentity.user_id == subject_id)
        )
    ).rowcount
    counts["saved_searches"] = (
        await session.execute(
            delete(SavedSearch).where(SavedSearch.user_id == subject_id)
        )
    ).rowcount
    counts.update(await _erase_repeatable(session, subject_id=subject_id))
    # Counts per account. The counts per client address name nobody and are
    # removed by retention.
    counts["sign_in_failure_counts"] = (
        await session.execute(
            delete(SignInFailureCount).where(SignInFailureCount.user_id == subject_id)
        )
    ).rowcount

    # Personal teams only, and "personal" is read from the schema rather than
    # guessed from the text: a team under an organisation flagged
    # ``is_personal`` that this user belongs to. Earlier this matched any team
    # of theirs whose name or description contained their address, which would
    # have renamed a SHARED team somebody had labelled with their email. That
    # team is other people's record; they navigate by its name, and an erasure
    # about one person must not rewrite what a group relies on. A shared team
    # carrying the address is left alone and written down in the processing
    # procedure instead, where somebody can decide about it deliberately.
    renamed = 0
    personal_teams = (
        (
            await session.execute(
                select(Team)
                .join(Membership, Membership.team_id == Team.id)
                .join(Organization, Organization.id == Team.organization_id)
                .where(Membership.user_id == subject_id)
                .where(Organization.is_personal.is_(True))
                # And nobody else is in it. ``create_team`` refuses to put a
                # team under a personal organisation, but ``add_team_member``
                # has no such check, so a super admin can place someone into
                # another person's personal team. Without this clause,
                # anonymising the guest would rename the host's team out from
                # under them, which is the same wrong this query narrowed away
                # from in the shared-team case.
                # Aliased: without it the inner Membership auto-correlates
                # with the one already joined above and the subquery loses its
                # FROM clause entirely.
                .where(
                    select(func.count())
                    .select_from(_other_members)
                    .where(_other_members.team_id == Team.id)
                    .scalar_subquery()
                    == 1
                )
            )
        )
        .scalars()
        .all()
    )
    for team in personal_teams:
        # Through the ORM on purpose, so the rename is audited. A security
        # review raised the opposite concern: that an audited rename would
        # write the old name, "<address>'s Team", back into the immutable
        # trail as the last act of erasing it. Checked rather than assumed.
        # ``core.audit._changed_columns`` records the NEW value of each changed
        # column and nothing else, so the row reads
        # ``{"name": "Personal team (...)", "description": null}``. The old
        # value is never transcribed, and skipping the ORM here would only
        # lose the record that the rename happened.
        team.name = personal_team_name(user_id=subject_id)
        team.description = None
        renamed += 1
    counts["teams_renamed"] = renamed

    user.email = _tombstone_email(subject_id)
    user.full_name = None
    # Through the choke point, not by assigning the column. ``set_password``
    # also stamps ``password_changed_at`` and drops the cached principal,
    # which is what actually refuses an access token minted moments earlier.
    # Deleting the refresh tokens above ends the ability to get a NEW access
    # token; without this the one already in a browser would keep working
    # against the anonymised account for the rest of its half hour. The value
    # is a real hash of something nobody holds, so every verify fails and the
    # column carries no shape a later reader could special-case.
    set_password(user, secrets.token_urlsafe(48))
    user.is_active = False

    await session.flush()

    # The audit rows. Refused by the database itself unless the approval above
    # is genuinely recorded, so this cannot run on an operator's say-so.
    counts["audit_rows_scrubbed"] = int(
        (
            await session.execute(
                text("SELECT audit_logs_scrub_pii(:s)"), {"s": subject_id}
            )
        ).scalar_one()
    )

    # The erasure records itself. Nothing else does: this command builds its
    # own engine and session, so the ORM audit listener that fires for every
    # write in the running application is not installed here, and without this
    # row the only account of an irreversible act would be one structlog line
    # and a state column on a table the application can UPDATE.
    #
    # Not installing the listener is deliberate rather than an oversight. It
    # writes the OLD value of every changed column into a fresh audit diff, and
    # `core.audit` masks only columns literally named `email` and `full_name`.
    # The team rename above changes `teams.name` from something like
    # "<address>'s Team", so an audited run would plant the subject's address
    # back into the immutable trail as the last act of erasing it.
    #
    # Hence a hand-built row carrying ids and counts and no values at all.
    await _record_erasure(session, subject_id=subject_id, request=request, counts=counts)

    await mark_executed(session, request_id=request.id)
    await session.commit()

    log.warning("anonymisation_completed", subject_user_id=str(subject_id), **counts)
    return counts


@dataclass
class CleaningResult:
    """What one pass over the already anonymised accounts did."""

    cleaned: dict[uuid.UUID, dict[str, int]] = field(default_factory=dict)
    #: Accounts with nothing left to erase.
    unchanged: int = 0
    skipped: dict[uuid.UUID, str] = field(default_factory=dict)
    #: Accounts whose transaction the database refused, with the error's type.
    failed: dict[uuid.UUID, str] = field(default_factory=dict)


async def _completed_request(
    session: AsyncSession, *, subject_id: uuid.UUID
) -> UserAnonymisationRequest | None:
    """The newest executed request the audit log corroborates, if there is one."""
    requests = (
        await session.execute(
            select(UserAnonymisationRequest)
            .where(UserAnonymisationRequest.subject_user_id == subject_id)
            .where(UserAnonymisationRequest.state == ANONYMISATION_EXECUTED)
            .order_by(UserAnonymisationRequest.executed_at.desc().nulls_last())
        )
    ).scalars()
    for request in requests.all():
        if await corroborating_audit_actions(session, request_id=request.id) >= _REQUEST_ACTIONS:
            return request
    return None


async def _clean_one(session: AsyncSession, *, subject_id: uuid.UUID) -> dict[str, int] | str:
    """Finish one earlier erasure and commit it. Counts, or why it was skipped."""
    # Locked, so the account cannot be given an address back between the check
    # and the erasure.
    user = await session.get(User, subject_id, with_for_update=True)
    if user is None or user.is_active or user.email != _tombstone_email(subject_id):
        return NOT_ANONYMISED
    request = await _completed_request(session, subject_id=subject_id)
    if request is None:
        return NOT_CORROBORATED

    counts = await _erase_repeatable(session, subject_id=subject_id)
    if any(counts.values()):
        await _record_erasure(
            session,
            subject_id=subject_id,
            request=request,
            counts=counts,
            already_anonymised=True,
        )
    await session.commit()
    return counts


async def clean_already_anonymised(
    factory: async_sessionmaker[AsyncSession],
) -> CleaningResult:
    """Erase what earlier versions left, for every account they anonymised.

    One transaction per account: an account that does not qualify, or that the
    database refuses, is reported and the rest are still done. Only
    :func:`_erase_repeatable` runs. The address, the password and the team name
    were dealt with by the approved run and are not touched again.
    """
    result = CleaningResult()
    async with factory() as session:
        subjects = (
            await session.execute(
                select(UserAnonymisationRequest.subject_user_id)
                .where(UserAnonymisationRequest.state == ANONYMISATION_EXECUTED)
                .distinct()
                .order_by(UserAnonymisationRequest.subject_user_id)
            )
        ).scalars().all()

    for subject_id in subjects:
        try:
            async with factory() as session:
                outcome = await _clean_one(session, subject_id=subject_id)
        except SQLAlchemyError as exc:
            # The type only: the message of a database error can quote values.
            result.failed[subject_id] = type(exc).__name__
            log.error(
                "anonymisation_cleaning_failed",
                subject_user_id=str(subject_id),
                error_type=type(exc).__name__,
            )
            continue
        if isinstance(outcome, str):
            result.skipped[subject_id] = outcome
        elif any(outcome.values()):
            result.cleaned[subject_id] = outcome
            log.warning(
                "anonymisation_cleaning_completed", subject_user_id=str(subject_id), **outcome
            )
        else:
            result.unchanged += 1
    return result


async def _is_table_owner(session: AsyncSession) -> bool:
    """Whether this connection may act as the owner of the portal's tables."""
    return bool(
        await session.scalar(
            text(
                "SELECT pg_has_role(current_user, relowner, 'MEMBER') "
                "FROM pg_class WHERE oid = 'report_downloads'::regclass"
            )
        )
    )


def _print_cleaning(result: CleaningResult) -> None:
    totals: Counter[str] = Counter()
    for counts in result.cleaned.values():
        totals.update(counts)
    print(
        f"already anonymised accounts: {len(result.cleaned)} cleaned, "
        f"{result.unchanged} with nothing left, {len(result.skipped)} skipped, "
        f"{len(result.failed)} failed"
    )
    for key in sorted(totals):
        print(f"  {key}: {totals[key]}")
    for subject_id, reason in result.skipped.items():
        print(f"  skipped {subject_id}: {reason}")
    for subject_id, error in result.failed.items():
        print(f"  failed {subject_id}: {error}")


def _yes(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"yes", "y", "true", "1"}


async def _main_clean(url: str) -> int:
    if os.getenv("SUBJECT_USER_ID", "").strip():
        print(
            "CLEAN_ALREADY_ANONYMISED covers every anonymised account; "
            "unset SUBJECT_USER_ID or unset CLEAN_ALREADY_ANONYMISED",
            file=sys.stderr,
        )
        return 2
    if not _yes("CONFIRM"):
        print("refusing to run without CONFIRM=yes. This cannot be undone.", file=sys.stderr)
        return 2

    engine = create_async_engine(url, **ENGINE_OPTIONS, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with factory() as session:
            if not await _is_table_owner(session):
                print(
                    "this connection does not own the portal's tables; "
                    "set DATABASE_URL_OWNER to the owner credential",
                    file=sys.stderr,
                )
                return 2
        result = await clean_already_anonymised(factory)
    finally:
        await engine.dispose()

    _print_cleaning(result)
    return 1 if result.failed else 0


async def _main() -> int:
    try:
        url = _database_url()
    except DatabaseUrlError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not url:
        print("DATABASE_URL_OWNER or DATABASE_URL must be set", file=sys.stderr)
        return 2
    if _yes("CLEAN_ALREADY_ANONYMISED"):
        return await _main_clean(url)

    raw = os.getenv("SUBJECT_USER_ID", "").strip()
    if not raw:
        print("SUBJECT_USER_ID must be set", file=sys.stderr)
        return 2
    try:
        subject_id = uuid.UUID(raw)
    except ValueError:
        print(f"SUBJECT_USER_ID is not a UUID: {raw!r}", file=sys.stderr)
        return 2

    if not _yes("CONFIRM"):
        # Two people already agreed, and this still asks. The approval was a
        # decision about the subject; this is a check that the operator meant
        # to run it now, against this id, on this deployment.
        print(
            "refusing to run without CONFIRM=yes. This cannot be undone.",
            file=sys.stderr,
        )
        return 2

    engine = create_async_engine(url, **ENGINE_OPTIONS, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with factory() as session:
            counts = await anonymise(session, subject_id=subject_id)
    finally:
        await engine.dispose()

    print(f"anonymised {subject_id}")
    for key in sorted(counts):
        print(f"  {key}: {counts[key]}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
