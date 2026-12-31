# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where a person can appear in the database, and what anonymising them does there.

``python -m scripts.anonymise_user`` erases a list of things, and a table added
later joins nobody's list by itself. This is that list, written down once:
every column that references ``users`` (with a foreign key or without one),
holds a client address, a browser, an email address or an account name, plus the
free text, JSON and branch name columns where a person can be mentioned. Each
has one answer: the value is cleared, the row is deleted, or it is kept for a
stated reason.

What holds it to the code
-------------------------
- ``tests/unit/test_user_data_inventory.py`` finds the columns that reference
  ``users`` or are typed or named like an address, a browser, an email or an
  account, and fails on one that is missing here. An id without a foreign key
  has to be here or in that test's list of ids that are not a person's. It
  cannot recognise a person inside free text or JSON, so those entries are
  added by whoever adds the column.
- ``tests/integration/test_anonymise_user_inventory.py`` stores a value in
  everything marked cleared or deleted, runs the command, and reads it back.

The guide ("What is erased", "What is retained" in the user anonymisation page)
says the same thing to operators. Change both.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Handling(StrEnum):
    """What the anonymisation command does with a column."""

    CLEARED = "cleared"
    ROW_DELETED = "row_deleted"
    RETAINED = "retained"


@dataclass(frozen=True)
class Entry:
    """One column's answer.

    ``reason`` is required for a retained column; on an erased one it says how
    far the erasing goes when that is not the whole column. ``repeatable`` marks what a
    run over already anonymised accounts (``CLEAN_ALREADY_ANONYMISED``) erases
    as well; everything else is erased only by the first, approved run.
    """

    handling: Handling
    reason: str = ""
    repeatable: bool = False


#: Column key meaning "the whole row", for tables whose rows are deleted.
ROW = "*"

_DELETED = Entry(Handling.ROW_DELETED)
_DELETED_REPEATABLE = Entry(Handling.ROW_DELETED, repeatable=True)
_CLEARED = Entry(Handling.CLEARED)
_CLEARED_REPEATABLE = Entry(Handling.CLEARED, repeatable=True)


def _kept(reason: str) -> Entry:
    return Entry(Handling.RETAINED, reason)


_REFERENCE = _kept("Says who did it. It points at the account row, which no longer names anybody.")
_BRANCH = _kept(
    "A branch name, chosen in the repository. It can have a person's name in it and "
    "says which code the record is about."
)
_OWN_AUDIT_ROWS = Entry(
    Handling.CLEARED,
    "On the rows this person is the actor of, and on rows that name no actor and that "
    "the log shows to be about their own sign-up, sessions, provider links and "
    "password resets, a reset somebody only asked for included. A row that names "
    "another actor keeps it, and so does one nothing ties to the person.",
)
_WORK_TEXT = _kept(
    "Text written into the organization's record of a decision or a piece of work. "
    "Other people rely on it, and it can mention anybody."
)
_SHARED_SETTING = _kept("A setting other people use. It is changed by hand if it names the person.")
_SHARED_ACCOUNT = _kept(
    "Names the account a shared credential signs in with. Clearing it would break the "
    "connection; replace the credential instead."
)
_HOST_ACCOUNT = _kept(
    "An account id at the code host, of the credential the portal posts with. "
    "Nothing links it to a portal user."
)
_HOST_SENDER = _kept(
    "Can hold the code host account whose push started the scan. Nothing links it to "
    "a portal user, so the command cannot tell whose it is."
)
_IMPORTED_DOCUMENT = _kept(
    "Can hold the author named in a document somebody imported. It describes the "
    "document, not a portal user."
)

INVENTORY: dict[str, dict[str, Entry]] = {
    # -- The account itself ------------------------------------------------
    "users": {
        "email": _CLEARED,
        "hashed_password": _CLEARED,
        "full_name": _CLEARED,
        "mfa_enabled": _CLEARED_REPEATABLE,
        "mfa_secret_encrypted": _CLEARED_REPEATABLE,
        "mfa_last_counter": _CLEARED_REPEATABLE,
        "mfa_changed_at": _kept("A time, and it keeps older access tokens refused."),
        "sessions_revoked_at": _kept("A time, and it keeps older access tokens refused."),
        "last_login_at": _kept("A time without an address. The audit log keeps the same sign-in."),
        "managed_by_user_id": _kept(
            "Says who answers for a service account. That account is not the person's: it "
            "keeps its own full_name and address, also when somebody named it after them."
        ),
    },
    # ``session_started_at`` included: the time goes with the row.
    "refresh_tokens": {ROW: _DELETED},
    "password_reset_tokens": {ROW: _DELETED},
    "oauth_identities": {ROW: _DELETED},
    "saved_searches": {ROW: _DELETED},
    "user_recovery_codes": {ROW: _DELETED_REPEATABLE},
    # The subject's own inbox. The same event in somebody else's inbox is that
    # person's record and stays until notification retention removes it.
    "notifications": {ROW: _DELETED_REPEATABLE},
    "notification_preferences": {
        "user_id": _kept("Four on/off switches. Nothing in the row describes the person.")
    },
    "memberships": {"user_id": _REFERENCE},
    # -- Records of what the person did ------------------------------------
    "audit_logs": {
        "ip": _OWN_AUDIT_ROWS,
        "user_agent": _OWN_AUDIT_ROWS,
        "actor_user_id": _REFERENCE,
        # The id of whatever was changed, as text: a user's own id for a change to
        # an account.
        "target_id": _REFERENCE,
        "diff": _kept(
            "The audit log is append-only. The one exception to that covers ip and "
            "user_agent and nothing else. A diff holds the changed columns as they "
            "were, unless core.audit masks the column by name: the title and body of "
            "a notification, a code host account name and free text stay readable."
        ),
    },
    "report_downloads": {
        "client_ip": _CLEARED_REPEATABLE,
        "user_agent": _CLEARED_REPEATABLE,
        "user_id": _REFERENCE,
    },
    "sign_in_failure_counts": {
        ROW: Entry(
            Handling.ROW_DELETED,
            "The counts of this account. The counts per client address do not say which "
            "account was tried, so the person's cannot be picked out. They and the hour's "
            "totals stay until retention deletes them after 90 days.",
        )
    },
    "security_check_upload_rejections": {
        "user_id": _kept(
            "An hourly count of refused uploads, without an address or content. "
            "Security check retention removes it."
        )
    },
    "user_anonymisation_requests": {
        "subject_user_id": _REFERENCE,
        "requested_by_user_id": _REFERENCE,
        "approved_by_user_id": _REFERENCE,
        "reason": _kept(
            "The record of why the erasure was asked for. The guide tells requesters "
            "not to put contact details in it."
        ),
    },
    # -- Teams -------------------------------------------------------------
    "groups": {
        "name": Entry(Handling.CLEARED, "Only a personal team nobody else belongs to."),
        "description": Entry(Handling.CLEARED, "Only a personal team nobody else belongs to."),
        "slug": _kept(
            "Part of the team's address. A personal team made at a provider sign-in has "
            "a short hash of the provider's account id in it, never a name."
        ),
    },
    # -- Projects, services and their settings -----------------------------
    "projects": {
        "owner_contact": _SHARED_SETTING,
        "name": _SHARED_SETTING,
        "description": _SHARED_SETTING,
        "default_branch": _BRANCH,
        "created_by_user_id": _REFERENCE,
    },
    "services": {"owner_team": _SHARED_SETTING},
    "deployment_records": {"reported_by_user_id": _REFERENCE},
    "notification_routing_rules": {"email_recipients": _SHARED_SETTING},
    "notice_templates": {
        "preface": _SHARED_SETTING,
        "footer": _SHARED_SETTING,
        "created_by_user_id": _REFERENCE,
    },
    "report_format_templates": {
        "header_text": _SHARED_SETTING,
        "org_label": _SHARED_SETTING,
        "created_by_user_id": _REFERENCE,
    },
    "gate_policies": {"created_by_user_id": _REFERENCE},
    "license_policies": {
        "license_exceptions": _WORK_TEXT,
        "malicious_exceptions": _WORK_TEXT,
        "created_by_user_id": _REFERENCE,
    },
    "group_license_exceptions": {"reason": _WORK_TEXT, "created_by_user_id": _REFERENCE},
    "security_check_policies": {"created_by_user_id": _REFERENCE},
    "scan_schedules": {
        "created_by_user_id": _REFERENCE,
        "last_edited_by_user_id": _REFERENCE,
    },
    # -- Credentials and connections ---------------------------------------
    "api_keys": {
        "name": _kept(
            "Identifies the key in lists and in the audit log. The key itself stops "
            "working when its issuer is deactivated."
        ),
        "created_by_user_id": _REFERENCE,
        "revoked_by_user_id": _REFERENCE,
    },
    "registry_credentials": {
        "username": _SHARED_ACCOUNT,
        "created_by_user_id": _REFERENCE,
    },
    "ticket_credentials": {
        "username": _SHARED_ACCOUNT,
        "created_by_user_id": _REFERENCE,
    },
    "vcs_connections": {
        "token_username": _SHARED_ACCOUNT,
        "token_user_id": _HOST_ACCOUNT,
        "created_by_user_id": _REFERENCE,
    },
    "github_app_credentials": {
        "created_by_user_id": _REFERENCE,
        "revoked_by_user_id": _REFERENCE,
    },
    "github_app_installations": {
        "account_login": _kept(
            "The code host account the app is installed on. The connection needs it."
        ),
        "created_by_user_id": _REFERENCE,
    },
    # -- Requests and decisions --------------------------------------------
    "change_requests": {
        "payload": _WORK_TEXT,
        "justification": _WORK_TEXT,
        "decision_note": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "decided_by_user_id": _REFERENCE,
    },
    "component_approvals": {
        "decision_note": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "decided_by_user_id": _REFERENCE,
    },
    "component_intake_requests": {
        "justification": _WORK_TEXT,
        "decision_note": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "decided_by_user_id": _REFERENCE,
    },
    "organization_component_verdicts": {
        "justification": _WORK_TEXT,
        "decision_note": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "decided_by_user_id": _REFERENCE,
    },
    "transition_approvals": {
        "justification": _WORK_TEXT,
        "decision_note": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "decided_by_user_id": _REFERENCE,
    },
    "finding_exceptions": {
        "justification": _WORK_TEXT,
        "reject_reason": _WORK_TEXT,
        "revoke_reason": _WORK_TEXT,
        "requested_by_user_id": _REFERENCE,
        "approval_target_user_id": _REFERENCE,
        "approver_user_id": _REFERENCE,
        "closed_by_user_id": _REFERENCE,
    },
    "obligation_fulfilments": {
        "evidence_note": _WORK_TEXT,
        "evidence_url": _WORK_TEXT,
        "assignee_user_id": _REFERENCE,
        "completed_by_user_id": _REFERENCE,
    },
    # -- Scans and findings ------------------------------------------------
    "scans": {
        "metadata": _HOST_SENDER,
        "input_document": _IMPORTED_DOCUMENT,
        "ref": _BRANCH,
        "requested_by_user_id": _REFERENCE,
    },
    "scan_followups": {"scan_metadata": _HOST_SENDER, "ref": _BRANCH},
    "source_match_evidence": {"ref": _BRANCH},
    "source_match_reviews": {"ref": _BRANCH},
    "source_match_decisions": {
        "ref": _BRANCH,
        "reason": _WORK_TEXT,
        "decided_by_user_id": _REFERENCE,
    },
    "source_match_bundles": {"ref": _BRANCH, "requested_by_user_id": _REFERENCE},
    "source_match_registrations": {"agreed_by_user_id": _REFERENCE},
    "source_match_projects": {
        "confirmed_branch": _BRANCH,
        "changed_by_user_id": _REFERENCE,
    },
    "remediation_pull_requests": {
        "base_branch": _BRANCH,
        "created_by_user_id": _REFERENCE,
    },
    "vulnerability_finding_verdict_archive": {
        "analysis_justification": _WORK_TEXT,
        "vex_origin": _IMPORTED_DOCUMENT,
        "analyst_user_id": _REFERENCE,
        "assignee_user_id": _REFERENCE,
    },
    "security_findings": {
        "analysis_justification": _WORK_TEXT,
        "revocation_note": _WORK_TEXT,
        "vex_origin": _IMPORTED_DOCUMENT,
        "analyst_user_id": _REFERENCE,
        "assignee_user_id": _REFERENCE,
        "revocation_confirmed_by_user_id": _REFERENCE,
    },
    "security_finding_holds": {"decided_by_user_id": _REFERENCE},
    "security_check_runs": {
        "ref": _BRANCH,
        "uploaded_by_user_id": _REFERENCE,
        # No foreign key on these two: a run outlives the account and the key.
        "scan_requester_id": _REFERENCE,
        "run_key_principal": _kept(
            "The id of the API key that uploaded the run, or of the account when a person "
            "did. An id only; it keeps a repeated upload from being stored twice."
        ),
    },
    "security_check_units": {
        "retired_reason": _WORK_TEXT,
        "retired_by_user_id": _REFERENCE,
    },
    "project_security_check_settings": {
        "reason": _WORK_TEXT,
        "baseline_source_reason": _WORK_TEXT,
        "updated_by_user_id": _REFERENCE,
        "baseline_source_changed_by_user_id": _REFERENCE,
    },
    "project_security_check_baseline_keys": {
        "declaration_note": _WORK_TEXT,
        "revoke_note": _WORK_TEXT,
        "key_minted_by_user_id": _REFERENCE,
        "designated_by_user_id": _REFERENCE,
        "revoked_by_user_id": _REFERENCE,
    },
    "sca_verdict_cutover_arming": {
        "operator": _kept(
            "Whatever the operator typed as their name when they ran the preview. "
            "The next full preview replaces it."
        )
    },
    # -- Build gate --------------------------------------------------------
    "gate_verdicts": {
        "delivery_poster_user_id": _HOST_ACCOUNT,
        "created_by_user_id": _REFERENCE,
    },
    "commit_status_pendings": {"poster_user_id": _HOST_ACCOUNT},
}


__all__ = ["INVENTORY", "ROW", "Entry", "Handling"]
