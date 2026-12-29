"""audit_logs_scrub_pii: also clear the subject's rows that name no actor

Revision ID: 0155
Revises: 0154
Create Date: 2026-12-27

Kind: schema (one nullable column, one function body replaced; no data)
Forward-only: yes

What:
  - ``audit_logs_scrub_pii(uuid)`` clears ``ip`` and ``user_agent`` on more
    rows: the ones that name no actor and that the log itself shows to be about
    the subject's own sign-up, sessions, provider links and password resets.
    The body says which, step by step.
  - ``user_anonymisation_requests.approved_scope``: what the approval covers,
    as a number. The service writes it when a request is approved
    (``ANONYMISATION_SCOPE``), and the function runs only for its own number.

What does not change:
  - The signature, the owner, ``SECURITY DEFINER``, the ``search_path`` ending
    in ``pg_temp``, and who may execute it (``scripts/restore.sh`` checks that
    by this signature).
  - An ``approved`` request is needed, not an ``executed`` one. An account
    anonymised earlier is finished with a new approved request.
  - ``audit_logs_prevent_mutation()``. The columns it lets this function clear
    are the same two.

Notes:
  - No request row is written. A request approved before this revision, or by a
    backend of the previous release during the upgrade, has NULL there and is
    refused: its approval was given for fewer rows. It is cancelled and asked
    for again. One that is still pending is approved as usual.
  - A nullable column without a default does not rewrite the table.
    ``lock_timeout`` is 10 seconds, as in 0150.
  - A row that names somebody else is never touched. ``actor_user_id`` is also
    NULL after the acting account was deleted (``ON DELETE SET NULL``), so on
    ``users`` rows only the columns a person's own sign-in or password reset
    writes qualify, and a sign-up's team, membership and organization have to
    share the ``created_at`` of the account's own create row, which is the
    transaction's.
  - ``request_id`` is not used to connect rows. The caller chooses it.
  - One UPDATE per kind of row, over ids collected first, so each uses an index
    that exists (``ix_audit_logs_diff_gin``,
    ``ix_audit_logs_target_table_target_id_created_at``).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0155"
down_revision: str | None = "0154"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# 0103's body up to the first UPDATE. SECURITY DEFINER, schema-qualified tables
# and a search_path ending in pg_temp, for the reasons 0080 gives.
_SCRUB_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_logs_scrub_pii(target_actor uuid)
RETURNS integer AS $$
DECLARE
  -- What this body clears. The same number as ANONYMISATION_SCOPE in
  -- models/user_anonymisation_request.py.
  scope CONSTANT integer := 2;
  touched integer := 0;
  step integer;
  approved integer;
  in_scope integer;
  subject text := target_actor::text;
  owned_by jsonb := jsonb_build_object('user_id', target_actor::text);
  owned_table text;
  ids text[];
  signup_rows uuid[];
BEGIN
  IF target_actor IS NULL THEN
    RAISE EXCEPTION 'audit_logs_scrub_pii requires an actor id'
      USING ERRCODE = '22004';
  END IF;

  -- The function checks the authorisation itself rather than trusting its
  -- caller to have done so. Without this, holding EXECUTE would BE the
  -- authorisation: anyone who could call it could erase any user's client
  -- details, and the two-person approval in front of it would be a formality
  -- the database never checked.
  SELECT count(*), count(*) FILTER (WHERE approved_scope = scope)
    INTO approved, in_scope
    FROM public.user_anonymisation_requests
   WHERE subject_user_id = target_actor
     -- 'approved' only. Including 'executed' would leave the door open for
     -- good: after one erasure, any audit row that ever appeared for that
     -- subject could be scrubbed again with no new decision by anyone. The
     -- operator command scrubs before it marks the request executed, so the
     -- narrower condition is the one it actually needs.
     AND state = 'approved'
     AND approved_by_user_id IS NOT NULL;

  IF approved = 0 THEN
    RAISE EXCEPTION
      'audit_logs_scrub_pii: no approved anonymisation request for %',
      target_actor
      USING ERRCODE = '42501';
  END IF;

  -- A NULL scope is not counted either.
  IF in_scope = 0 THEN
    RAISE EXCEPTION
      'audit_logs_scrub_pii: the approved request for % does not cover what is cleared now',
      target_actor
      USING ERRCODE = '42501',
            HINT = 'Cancel the request, open a new one and have it approved.';
  END IF;

  PERFORM set_config('bomlens_portal.audit_scrub', 'on', true);

  -- 1. The rows that name the subject as the actor.
  UPDATE public.audit_logs
     SET ip = NULL, user_agent = NULL
   WHERE actor_user_id = target_actor
     AND (ip IS NOT NULL OR user_agent IS NOT NULL);
  GET DIAGNOSTICS step = ROW_COUNT;
  touched := touched + step;

  -- Everything below touches only rows that name no actor.

  -- 2. Sessions, reset links and provider links. An update row holds only what
  -- changed, so the owner is read from the row that created the record. That
  -- row may name an actor (a sign-in names the person, a reset link sent by an
  -- administrator names the administrator): it is evidence here, and it is
  -- cleared only if it names nobody.
  FOREACH owned_table IN ARRAY
    ARRAY['refresh_tokens', 'password_reset_tokens', 'oauth_identities']
  LOOP
    SELECT array_agg(DISTINCT c.target_id) INTO ids
      FROM public.audit_logs c
     WHERE c.target_table = owned_table
       AND c.action = 'create'
       AND c.target_id IS NOT NULL
       AND c.diff @> owned_by;

    -- An id that a second create row gives to somebody else is left alone.
    SELECT array_agg(o.id) INTO ids
      FROM unnest(ids) AS o(id)
     WHERE NOT EXISTS (
             SELECT 1
               FROM public.audit_logs c
              WHERE c.target_table = owned_table
                AND c.target_id = o.id
                AND c.action = 'create'
                AND c.diff ->> 'user_id' <> subject);

    UPDATE public.audit_logs
       SET ip = NULL, user_agent = NULL
     WHERE target_table = owned_table
       AND target_id = ANY (ids)
       AND actor_user_id IS NULL
       AND (ip IS NOT NULL OR user_agent IS NOT NULL);
    GET DIAGNOSTICS step = ROW_COUNT;
    touched := touched + step;

    -- Old create rows have no target_id. They still say whose record it was.
    UPDATE public.audit_logs
       SET ip = NULL, user_agent = NULL
     WHERE target_table = owned_table
       AND target_id IS NULL
       AND action = 'create'
       AND diff @> owned_by
       AND actor_user_id IS NULL
       AND (ip IS NOT NULL OR user_agent IS NOT NULL);
    GET DIAGNOSTICS step = ROW_COUNT;
    touched := touched + step;
  END LOOP;

  -- 3. The account's own row: created, or changed only in columns that a
  -- sign-in or a finished password reset writes. A change to anything else (a
  -- role, the active flag) was somebody else's, whose account may be gone. The
  -- CASE keeps "-" away from a diff that is not an object, which it refuses.
  UPDATE public.audit_logs
     SET ip = NULL, user_agent = NULL
   WHERE target_table = 'users'
     AND target_id = subject
     AND actor_user_id IS NULL
     AND (ip IS NOT NULL OR user_agent IS NOT NULL)
     AND (action = 'create'
          OR (action = 'update'
              AND CASE WHEN jsonb_typeof(diff) = 'object'
                       THEN diff <> '{}'::jsonb
                            AND diff - ARRAY['last_login_at', 'hashed_password',
                                             'password_changed_at'] = '{}'::jsonb
                       ELSE false
                  END));
  GET DIAGNOSTICS step = ROW_COUNT;
  touched := touched + step;

  -- 4. The team and membership a sign-up creates, and the organization when it
  -- creates one too. They are written in the transaction that creates the
  -- account, so they carry the created_at of the subject's own create row. That
  -- is what tells the subject's team from one they were added to later. Rows
  -- from before 0088 say teams and team_id.
  SELECT array_agg(r.id) INTO signup_rows
    FROM public.audit_logs u
    JOIN public.audit_logs m
      ON m.target_table = 'memberships'
     AND m.action = 'create'
     AND m.actor_user_id IS NULL
     AND m.diff @> owned_by
     AND m.created_at = u.created_at
    JOIN public.audit_logs t
      ON t.target_table IN ('groups', 'teams')
     AND t.target_id = coalesce(m.diff ->> 'group_id', m.diff ->> 'team_id')
     AND t.action = 'create'
     AND t.actor_user_id IS NULL
     AND t.created_at = u.created_at
    LEFT JOIN public.audit_logs o
      ON o.target_table = 'organizations'
     AND o.target_id = t.diff ->> 'organization_id'
     AND o.action = 'create'
     AND o.actor_user_id IS NULL
     AND o.created_at = u.created_at
   CROSS JOIN LATERAL (VALUES (m.id), (t.id), (o.id)) AS r(id)
   WHERE u.target_table = 'users'
     AND u.target_id = subject
     AND u.action = 'create'
     AND u.actor_user_id IS NULL
     AND r.id IS NOT NULL;

  UPDATE public.audit_logs
     SET ip = NULL, user_agent = NULL
   WHERE id = ANY (signup_rows)
     AND (ip IS NOT NULL OR user_agent IS NOT NULL);
  GET DIAGNOSTICS step = ROW_COUNT;
  touched := touched + step;

  -- Off again inside the same transaction, so nothing after this call in the
  -- same statement batch inherits the exception.
  PERFORM set_config('bomlens_portal.audit_scrub', 'off', true);
  RETURN touched;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
   SET search_path = pg_catalog, public, pg_temp;
""".strip()


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "user_anonymisation_requests", sa.Column("approved_scope", sa.Integer(), nullable=True)
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")
    op.execute(_SCRUB_FUNCTION)
    # CREATE OR REPLACE keeps the owner and the privileges; stated again so the
    # rule does not depend on that.
    op.execute("REVOKE ALL ON FUNCTION audit_logs_scrub_pii(uuid) FROM PUBLIC;")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
