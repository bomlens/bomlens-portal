"""services: a deployable unit grouping projects of one group's tree (stage 3)

Revision ID: 0119
Revises: 0117
Create Date: 2026-12-18

Phase: DevSecOps stage 3, unit 3-04
Kind: schema (two new empty tables, one unique index on ``groups``, two
      triggers; no data migration)
Forward-only: yes

What:
  - ``services``: organization, owner group, name (unique per owner group),
    owner team as a free-text label of a team (not a person, so it is
    neither masked nor anonymised), ``exposure`` (internet, internal, unknown),
    ``environment`` (production, non_production, unknown),
    ``data_classification`` (public, internal, confidential, restricted,
    unknown), all three VARCHAR with a CHECK and ``unknown`` by default,
    ``created_at`` and ``updated_at``.
  - ``service_projects``: one row per (service, project) pair. A project may
    belong to several services (a shared library).
  - ``groups`` gets a unique index on ``(id, organization_id)`` so that
    ``services (owner_group_id, organization_id)`` can reference it: a
    service's organization is always its owner group's.
  - Trigger ``trg_service_projects_scope`` (INSERT, and UPDATE of either
    column): the linked project's group belongs to the service's
    organization, and is the owner group or a group below it
    (``groups.path`` holds the ancestor ids, 0091). The organization is
    checked first and separately, because the database does not stop a
    group's parent from being in another organization.
  - Trigger ``trg_services_owner_scope`` (UPDATE of ``owner_group_id`` or
    ``organization_id``): moving a service to another owner group is refused
    while a linked project would fall outside the new group's tree.
  - GRANTs to ``trustedoss_app``: SELECT, INSERT, UPDATE on ``services``;
    SELECT, INSERT, DELETE on ``service_projects`` (unlinking deletes the
    row; a link is never edited in place).

Why:
  - Stage 3 units plan (2026-12-18), unit 3-04, D3-3 as amended by
    revision 1: a service is its own entity with one owner group, and may
    only bundle projects of that group's tree. A group is the permission
    boundary; a service that reached across it would show a project's
    results to people who cannot see the project.
  - D3-9 and D3-11: exposure and environment are the service attributes the
    priority model reads. Lowering either becomes a subject of the stage 4
    change requests (``service_attribute``); until then the API (3-05)
    records it in the audit trail.

Notes:
  - The triggers check at write time only. A later move of the project to
    another group, or of one of its groups to another parent, is not
    re-checked and can leave a link pointing outside the owner group's tree
    (pinned by ``tests/integration/test_services_schema.py``). So can turning
    ``GROUP_CASCADE_ENABLED`` off, which the database cannot see. Reads (unit
    3-05) therefore filter the linked projects by ``subtree_scope_filter``
    every time, and never trust the link alone. A concurrent move during the
    INSERT ends in the same state as a move just after it, which reads
    handle, so the trigger takes no lock.
  - Archived projects: a link survives archiving and restoring the project.
    Reads leave archived projects out; refusing a new link to an archived
    project is the API's check (3-05), not the trigger's.
  - Deletes: an organization or owner group deletion removes its services
    (CASCADE, as for projects), and a service or project deletion removes its
    links. The app role gets no DELETE on ``services``: 3-05 has no service
    deletion.
  - Audit: both tables are audited by the ORM flush listener
    (``core.audit``), like every table not listed in ``_NON_AUDITED_TABLES``.
  - Numbered 0119: 0118 stays unused, because a database that applied the
    withdrawn 0118 would skip a new one (revision 1 of the stage 3 plan).
  - Plain DDL inside the revision's transaction. No ``CONCURRENTLY``. The
    locks, held until the upgrade commits: ``SHARE`` on ``groups`` for the
    unique index build (``groups`` is small), and ``SHARE ROW EXCLUSIVE`` on
    ``organizations``, ``groups`` and ``projects`` for the new FKs that
    reference them. Writes to those three tables wait for the upgrade;
    reads do not. ``lock_timeout`` is set to 10 seconds first, so an upgrade
    that meets a running worker fails fast and can be retried with the
    workers stopped, instead of queueing behind it and blocking everything
    after.
  - Concurrency: the link trigger reads the service row ``FOR SHARE``. A
    move of the service's owner that is not yet committed makes a link
    insert wait and then check against the committed owner; a link insert
    not yet committed makes the move wait and then see the link. Without
    the lock both could commit and leave a link outside the tree.
  - Vocabularies are written out below and frozen with this revision. The
    same tuples live in ``models.security_finding_vocab``; contract tests
    hold the copies together.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0119"
down_revision: str | None = "0117"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")
UNKNOWN = sa.text("'unknown'")

# Frozen with this revision; a change is a new revision replacing the CHECK.
_EXPOSURES = ("internet", "internal", "unknown")
_ENVIRONMENTS = ("production", "non_production", "unknown")
_DATA_CLASSIFICATIONS = ("public", "internal", "confidential", "restricted", "unknown")

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_services_exposure": _EXPOSURES,
    "ck_services_environment": _ENVIRONMENTS,
    "ck_services_data_classification": _DATA_CLASSIFICATIONS,
}


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _create_services() -> None:
    t = "services"
    # A unique index, not a constraint: an FK can reference it, and building
    # it takes SHARE on groups where ADD CONSTRAINT takes ACCESS EXCLUSIVE.
    op.create_index("uq_groups_id_organization", "groups", ["id", "organization_id"], unique=True)
    op.create_table(
        t,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "organization_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("owner_team", sa.String(255), nullable=True),
        sa.Column("exposure", sa.String(16), nullable=False, server_default=UNKNOWN),
        sa.Column("environment", sa.String(16), nullable=False, server_default=UNKNOWN),
        sa.Column("data_classification", sa.String(16), nullable=False, server_default=UNKNOWN),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.ForeignKeyConstraint(
            ["owner_group_id", "organization_id"],
            ["groups.id", "groups.organization_id"],
            ondelete="CASCADE",
            name=f"fk_{t}_owner_group",
        ),
        sa.CheckConstraint(_in("exposure", _EXPOSURES), name=f"ck_{t}_exposure"),
        sa.CheckConstraint(_in("environment", _ENVIRONMENTS), name=f"ck_{t}_environment"),
        sa.CheckConstraint(
            _in("data_classification", _DATA_CLASSIFICATIONS), name=f"ck_{t}_data_classification"
        ),
        sa.CheckConstraint("btrim(name) <> ''", name=f"ck_{t}_name_not_blank"),
        sa.CheckConstraint(
            "owner_team IS NULL OR btrim(owner_team) <> ''", name=f"ck_{t}_owner_team_not_blank"
        ),
        # Leads with owner_group_id, so it also serves the owner group FK.
        sa.UniqueConstraint("owner_group_id", "name", name=f"uq_{t}_owner_group_name"),
    )
    # Services of an organization by name; serves the organizations FK.
    op.create_index(f"ix_{t}_organization_name", t, ["organization_id", "name"])


def _create_service_projects() -> None:
    t = "service_projects"
    op.create_table(
        t,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "service_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("services.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        # Leads with service_id, so it also serves the services FK.
        sa.UniqueConstraint("service_id", "project_id", name=f"uq_{t}_service_project"),
    )
    # The services of a project; serves the projects FK.
    op.create_index(f"ix_{t}_project_id", t, ["project_id"])


# The project's group must be in the service's organization and be the owner
# group or one of its descendants. The organization is checked first, so a
# project of another organization is refused by that check even when its
# group's ``path`` happens to name the owner group.
_LINK_SCOPE = """
CREATE FUNCTION service_projects_check_scope()
RETURNS trigger AS $$
DECLARE
  svc record;
  grp record;
BEGIN
  -- FOR SHARE: wait for an uncommitted owner move, and hold one off until
  -- this link commits (see Notes).
  SELECT s.organization_id, s.owner_group_id INTO svc
    FROM public.services s
   WHERE s.id = NEW.service_id
     FOR SHARE;
  IF NOT FOUND THEN
    RETURN NEW;  -- the FK reports a missing service
  END IF;
  SELECT g.id, g.organization_id, g.path INTO grp
    FROM public.projects p JOIN public.groups g ON g.id = p.group_id
   WHERE p.id = NEW.project_id;
  IF NOT FOUND THEN
    RETURN NEW;  -- the FK reports a missing project
  END IF;
  IF grp.organization_id <> svc.organization_id THEN
    RAISE EXCEPTION 'a service links only projects of its own organization'
      USING ERRCODE = 'check_violation', TABLE = 'service_projects',
            CONSTRAINT = 'trg_service_projects_scope_organization';
  END IF;
  IF grp.id <> svc.owner_group_id AND NOT (svc.owner_group_id = ANY (grp.path)) THEN
    RAISE EXCEPTION 'a service links only projects of its owner group''s tree'
      USING ERRCODE = 'check_violation', TABLE = 'service_projects',
            CONSTRAINT = 'trg_service_projects_scope_subtree';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE TRIGGER trg_service_projects_scope
  BEFORE INSERT OR UPDATE OF service_id, project_id ON service_projects
  FOR EACH ROW EXECUTE FUNCTION service_projects_check_scope();
"""

# Moving a service to another owner group keeps every link inside the new
# group's tree. The organization follows the owner group through the
# composite FK, so only the tree needs checking here.
_OWNER_SCOPE = """
CREATE FUNCTION services_check_owner_scope()
RETURNS trigger AS $$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM public.service_projects sp
      JOIN public.projects p ON p.id = sp.project_id
      JOIN public.groups g ON g.id = p.group_id
     WHERE sp.service_id = NEW.id
       AND (g.organization_id <> NEW.organization_id
            OR (g.id <> NEW.owner_group_id AND NOT (NEW.owner_group_id = ANY (g.path))))
  ) THEN
    RAISE EXCEPTION 'a linked project would fall outside the new owner group''s tree'
      USING ERRCODE = 'check_violation', TABLE = 'services',
            CONSTRAINT = 'trg_services_owner_scope';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE TRIGGER trg_services_owner_scope
  BEFORE UPDATE OF owner_group_id, organization_id ON services
  FOR EACH ROW
  WHEN (NEW.owner_group_id IS DISTINCT FROM OLD.owner_group_id
        OR NEW.organization_id IS DISTINCT FROM OLD.organization_id)
  EXECUTE FUNCTION services_check_owner_scope();
"""


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE ON services TO trustedoss_app;
                REVOKE DELETE ON services FROM trustedoss_app;
                GRANT SELECT, INSERT, DELETE ON service_projects TO trustedoss_app;
                REVOKE UPDATE ON service_projects FROM trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    _create_services()
    _create_service_projects()
    op.execute(_LINK_SCOPE)
    op.execute(_OWNER_SCOPE)
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
