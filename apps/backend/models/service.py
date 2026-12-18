# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Services: a deployable unit that groups projects (stage 3, migration 0119).

A service belongs to one owner group and bundles projects of that group's
tree (decision D3-3). A project may belong to several services, such as a
shared library. Exposure and environment are what a person declares about
where the service runs; the priority model reads them.

Two triggers (0119) keep a link inside the owner group's tree and
organization when it is written, and refuse moving a service to an owner
group whose tree would leave a linked project outside. They check only at
write time: a later move of a project or a group is not re-checked, and
``GROUP_CASCADE_ENABLED`` is invisible to the database. Every read filters
the linked projects through ``subtree_scope_filter`` again (stage 3 plan,
revision 1) and leaves archived projects out; a link survives archiving.

Closed vocabularies live in :mod:`models.security_finding_vocab`.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list
from .security_finding_vocab import (
    SERVICE_ATTRIBUTE_UNKNOWN,
    SERVICE_DATA_CLASSIFICATION_VALUES,
    SERVICE_ENVIRONMENT_VALUES,
    SERVICE_EXPOSURE_VALUES,
)

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
# The server default is a vocabulary constant, never outside input.
# nosemgrep: avoid-sqlalchemy-text
UNKNOWN = text(f"'{SERVICE_ATTRIBUTE_UNKNOWN}'")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


class Service(Base):
    """A deployable unit owned by one group."""

    __tablename__ = "services"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    #: Always the owner group's organization (composite FK to ``groups``).
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: The team that runs the service, as a free-text label. It names a
    #: team, not a person, so it is neither masked in logs nor anonymised.
    owner_team: Mapped[str | None] = mapped_column(String(255), nullable=True)
    exposure: Mapped[str] = mapped_column(String(16), nullable=False, server_default=UNKNOWN)
    environment: Mapped[str] = mapped_column(String(16), nullable=False, server_default=UNKNOWN)
    data_classification: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=UNKNOWN
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["owner_group_id", "organization_id"],
            ["groups.id", "groups.organization_id"],
            ondelete="CASCADE",
            name="fk_services_owner_group",
        ),
        CheckConstraint(_in("exposure", SERVICE_EXPOSURE_VALUES), name="ck_services_exposure"),
        CheckConstraint(
            _in("environment", SERVICE_ENVIRONMENT_VALUES), name="ck_services_environment"
        ),
        CheckConstraint(
            _in("data_classification", SERVICE_DATA_CLASSIFICATION_VALUES),
            name="ck_services_data_classification",
        ),
        CheckConstraint("btrim(name) <> ''", name="ck_services_name_not_blank"),
        CheckConstraint(
            "owner_team IS NULL OR btrim(owner_team) <> ''",
            name="ck_services_owner_team_not_blank",
        ),
        UniqueConstraint("owner_group_id", "name", name="uq_services_owner_group_name"),
        Index("ix_services_organization_name", "organization_id", "name"),
    )

    def audit_update_extras(self, previous: dict[str, object]) -> dict[str, object]:
        """Extra keys for this row's update audit diff (D3-9, read by
        :func:`core.audit._augment_declared_changes`).

        For a changed ``exposure`` or ``environment``: the prior value
        (``previous_exposure``), whether the change lowers priority
        (``exposure_lowered``, by
        :func:`services.finding_priority.service_change_lowers_priority`),
        and ``lowered`` when either did. The history endpoint and the stage 4
        change requests (``service_attribute``) read these. A prior value the
        session never loaded counts as lowering, so an unknown step is
        flagged rather than hidden.
        """
        # Imported here: the model layer does not depend on services at import.
        from services.finding_priority import service_change_lowers_priority

        extras: dict[str, object] = {}
        lowered = False
        for attribute in ("exposure", "environment"):
            if attribute not in previous:
                continue
            old = previous[attribute]
            new = getattr(self, attribute)
            attribute_lowered = old is None or service_change_lowers_priority(
                attribute, str(old), str(new)
            )
            extras[f"previous_{attribute}"] = old
            extras[f"{attribute}_lowered"] = attribute_lowered
            lowered = lowered or attribute_lowered
        if extras:
            extras["lowered"] = lowered
        return extras


class ServiceProject(Base):
    """A project bundled into a service."""

    __tablename__ = "service_projects"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        UniqueConstraint("service_id", "project_id", name="uq_service_projects_service_project"),
        Index("ix_service_projects_project_id", "project_id"),
    )


__all__ = ["Service", "ServiceProject"]
