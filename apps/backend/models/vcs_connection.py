# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host connections (DevSecOps stage 4, unit 4-07).

A connection is one token a super_admin registered for one code host, bound
to the groups whose projects may use it. A project uses a connection only
when the host of its ``git_url`` matches the connection's ``base_url``, and
the repository the portal writes to is always derived from that ``git_url``,
never from request input (``services.vcs_connection_service``).

``token_encrypted`` is Fernet ciphertext from ``core.crypto.encrypt_secret``.
The column name is in ``core.audit._SENSITIVE_COLUMNS`` and in
``core.encrypted_columns.ENCRYPTED_COLUMNS``: no create, rotate or delete
copies ciphertext into ``audit_logs.diff``, and key rotation re-encrypts it.

``token_user_id`` is the host account the token posts as, read from the host
when the token is stored. Forgery detection (unit 4-14) compares the author
of the newest status of our name with it.

``api_base_url`` is derived from ``host_kind`` and ``base_url`` and is the
only host outbound calls go to. It is stored so a reader does not re-derive
it, and nothing accepts it as input.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: Host kinds an adapter exists for (``integrations.vcs``).
VCS_HOST_KINDS: tuple[str, ...] = ("github", "gitlab")


class VcsConnection(Base):
    """One token for one code host, registered by a super_admin."""

    __tablename__ = "vcs_connections"
    __table_args__ = (
        CheckConstraint("host_kind IN ('github', 'gitlab')", name="ck_vcs_connections_host_kind"),
        UniqueConstraint("name", name="uq_vcs_connections_name"),
        Index("ix_vcs_connections_base_url", "base_url"),
        Index("ix_vcs_connections_created_by_user_id", "created_by_user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    host_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: ``scheme://host[:port][/prefix]``, lower-case host, no trailing slash.
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    api_base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    #: Fernet ciphertext. NEVER the plaintext, and masked in the audit diff.
    token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    token_user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    token_username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    token_rotated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )


class VcsConnectionGroup(Base):
    """One group a connection serves."""

    __tablename__ = "vcs_connection_groups"
    __table_args__ = (
        UniqueConstraint(
            "connection_id", "group_id", name="uq_vcs_connection_groups_connection_group"
        ),
        Index("ix_vcs_connection_groups_group_id", "group_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    connection_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("vcs_connections.id", ondelete="CASCADE"), nullable=False
    )
    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("groups.id", ondelete="CASCADE"), nullable=False
    )
    #: Repository namespaces the binding serves, such as ``platform`` or
    #: ``platform/api``. Empty serves every repository the token reaches on
    #: the host. Compared case-insensitively by whole path segments
    #: (``services.vcs_connection_service.namespace_covers``).
    allowed_namespaces: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, default=list, server_default=text("'{}'::text[]")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )


__all__ = ["VCS_HOST_KINDS", "VcsConnection", "VcsConnectionGroup"]
