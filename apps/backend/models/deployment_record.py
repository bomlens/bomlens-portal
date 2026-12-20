# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment records: which scan of a project a service runs in an
environment, as a person or CI reported it (stage 3, unit 3-14, migration
0133, D3-11).

A record is a reported value. The portal does not check that the scan is
what runs; it keeps what was reported, who reported it and when. The newest
record of one ``(service_id, project_id, environment)`` is the current one
(by ``reported_at``, then ``id``); the older ones are history. Model p2 of
the finding priority reads the current production records
(:mod:`services.deployment_records`).

A record names a scan, a release label, or both. ``scan_id`` carries no
foreign key: it is the reported reference, kept as reported. Retention or a
person may delete the scan; the record then still says what was reported,
and a reader resolves it to nothing. A release label resolves to the
project's live scan carrying that label (``scans.metadata.release``, never
superseded and never pruned by retention while it is live).

Rows are written once and never updated. Old history goes with the daily
retention beat (``tasks.deployment_record_retention``); a current record
stays until a newer one replaces it or its service or project is deleted.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Final

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import REPORTED_ENVIRONMENT_VALUES, sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: Where the environment words come from: the same two the CI upload's
#: reported ``environment`` takes (unit 3-09).
DEPLOYMENT_ENVIRONMENT_VALUES: tuple[str, ...] = REPORTED_ENVIRONMENT_VALUES

#: The environment whose current record raises a finding's priority (p2).
DEPLOYMENT_PRODUCTION: Final = "production"

#: Who reported: a person with a session, or CI with an API key.
DEPLOYMENT_SOURCE_HUMAN: Final = "human"
DEPLOYMENT_SOURCE_CI: Final = "ci"
DEPLOYMENT_SOURCE_VALUES: tuple[str, ...] = (DEPLOYMENT_SOURCE_HUMAN, DEPLOYMENT_SOURCE_CI)

#: Longest release label, the length ``scans.metadata.release`` is read at.
DEPLOYMENT_RELEASE_LABEL_MAX: Final = 255


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


class DeploymentRecord(Base):
    """One reported deployment of a project's scan for a service."""

    __tablename__ = "deployment_records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    environment: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The reported scan. No foreign key: kept as reported (module docstring).
    scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    release_label: Mapped[str | None] = mapped_column(
        String(DEPLOYMENT_RELEASE_LABEL_MAX), nullable=True
    )
    source: Mapped[str] = mapped_column(String(8), nullable=False)
    reported_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reported_by_api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            _in("environment", DEPLOYMENT_ENVIRONMENT_VALUES),
            name="ck_deployment_records_environment",
        ),
        CheckConstraint(
            _in("source", DEPLOYMENT_SOURCE_VALUES), name="ck_deployment_records_source"
        ),
        CheckConstraint(
            "scan_id IS NOT NULL OR release_label IS NOT NULL",
            name="ck_deployment_records_names_a_version",
        ),
        CheckConstraint(
            "release_label IS NULL OR btrim(release_label) <> ''",
            name="ck_deployment_records_release_label_not_blank",
        ),
        CheckConstraint(
            "source = 'ci' OR reported_by_api_key_id IS NULL",
            name="ck_deployment_records_human_has_no_key",
        ),
        CheckConstraint(
            "source = 'human' OR reported_by_user_id IS NULL",
            name="ck_deployment_records_ci_has_no_user",
        ),
        # The current record of one (service, project, environment) and the
        # history newest first; leads with service_id, so it serves that FK.
        Index(
            "ix_deployment_records_service_current",
            "service_id",
            "project_id",
            "environment",
            text("reported_at DESC"),
            text("id DESC"),
        ),
        # The current records of one project (priority model p2); serves the
        # projects FK.
        Index(
            "ix_deployment_records_project_current",
            "project_id",
            "environment",
            "service_id",
            text("reported_at DESC"),
            text("id DESC"),
        ),
        Index("ix_deployment_records_reported_at", "reported_at"),
        Index(
            "ix_deployment_records_reported_by_user_id",
            "reported_by_user_id",
            postgresql_where=text("reported_by_user_id IS NOT NULL"),
        ),
        Index(
            "ix_deployment_records_reported_by_api_key_id",
            "reported_by_api_key_id",
            postgresql_where=text("reported_by_api_key_id IS NOT NULL"),
        ),
    )


__all__ = [
    "DEPLOYMENT_ENVIRONMENT_VALUES",
    "DEPLOYMENT_PRODUCTION",
    "DEPLOYMENT_RELEASE_LABEL_MAX",
    "DEPLOYMENT_SOURCE_CI",
    "DEPLOYMENT_SOURCE_HUMAN",
    "DEPLOYMENT_SOURCE_VALUES",
    "DeploymentRecord",
]
