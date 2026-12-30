# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The match service of the deployment, and the projects it is used for.

* ``source_match_registrations``: one row per generation, at most one of them
  live. The address of a row never changes: another address is a new generation,
  so a key can only go to the address it was entered for. A closed row stays
  without its key, to say where earlier results came from.
* ``source_match_projects``: a project's own choice, per generation. A new
  generation starts with those that turned it off, and no others.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Final

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: Only the projects that were turned on.
APPLY_TO_SELECTED: Final = "selected"
#: Every project with a default branch set, except those turned off.
APPLY_TO_ALL: Final = "all"
SOURCE_MATCH_SCOPES: tuple[str, ...] = (APPLY_TO_SELECTED, APPLY_TO_ALL)

PROJECT_ENABLED: Final = "enabled"
PROJECT_EXCLUDED: Final = "excluded"
SOURCE_MATCH_PROJECT_STATES: tuple[str, ...] = (PROJECT_ENABLED, PROJECT_EXCLUDED)


class SourceMatchRegistration(Base):
    __tablename__ = "source_match_registrations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    #: Never used twice: the rows are kept, and a new one takes the next number.
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    #: Goes up with every change of the row.
    revision: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    #: ``scheme://host[:port]``, as ``integrations.bomlens.source_match.match_origin``.
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    #: Docker only. NULL for a service without a key, and once the row is closed.
    api_key_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Kubernetes only: the Secret an operator made with the address and the key.
    secret_name: Mapped[str | None] = mapped_column(String(253), nullable=True)
    secret_has_key: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    apply_to: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'selected'")
    )
    #: Who agreed that file paths, names and hashes are sent to ``host``, and when.
    agreed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    agreed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("generation", name="uq_source_match_registrations_generation"),
        CheckConstraint(
            "generation > 0 AND revision > 0", name="ck_source_match_registrations_numbers"
        ),
        CheckConstraint(
            f"apply_to IN {sql_in_list(SOURCE_MATCH_SCOPES)}",
            name="ck_source_match_registrations_apply_to",
        ),
        CheckConstraint(
            "secret_name IS NULL OR api_key_encrypted IS NULL",
            name="ck_source_match_registrations_one_credential",
        ),
        CheckConstraint(
            "secret_name IS NOT NULL OR NOT secret_has_key",
            name="ck_source_match_registrations_secret_key",
        ),
        CheckConstraint(
            "deleted_at IS NULL OR (api_key_encrypted IS NULL AND NOT enabled)",
            name="ck_source_match_registrations_closed",
        ),
        Index(
            "uq_source_match_registrations_one_live",
            text("(deleted_at IS NULL)"),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_source_match_registrations_agreed_by_user_id", "agreed_by_user_id"),
    )


class SourceMatchProject(Base):
    __tablename__ = "source_match_projects"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    generation: Mapped[int] = mapped_column(
        Integer, ForeignKey("source_match_registrations.generation"), nullable=False
    )
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    #: The default branch somebody confirmed when they turned the match on.
    confirmed_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    changed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        UniqueConstraint(
            "project_id", "generation", name="uq_source_match_projects_project_generation"
        ),
        CheckConstraint(
            f"state IN {sql_in_list(SOURCE_MATCH_PROJECT_STATES)}",
            name="ck_source_match_projects_state",
        ),
        CheckConstraint(
            "state <> 'enabled' OR confirmed_branch IS NOT NULL",
            name="ck_source_match_projects_branch",
        ),
        CheckConstraint("revision > 0", name="ck_source_match_projects_revision"),
        Index("ix_source_match_projects_generation", "generation"),
        Index("ix_source_match_projects_changed_by_user_id", "changed_by_user_id"),
    )


__all__ = [
    "APPLY_TO_ALL",
    "APPLY_TO_SELECTED",
    "PROJECT_ENABLED",
    "PROJECT_EXCLUDED",
    "SOURCE_MATCH_PROJECT_STATES",
    "SOURCE_MATCH_SCOPES",
    "SourceMatchProject",
    "SourceMatchRegistration",
]
