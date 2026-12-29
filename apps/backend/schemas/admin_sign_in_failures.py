# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas of ``GET /v1/admin/sign-in-failures``."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class FailureCounts(BaseModel):
    """Failed sign-ins by how the attempt ended."""

    wrong_password: int = Field(
        description="The address and password did not match an account that can sign in."
    )
    wrong_code: int = Field(description="The password was right, the second-factor code was not.")
    account_paused: int = Field(
        description="Refused untried: too many attempts on the same account address had failed."
    )
    rate_limited: int = Field(
        description="Refused untried: too many requests from the same client address."
    )
    total: int


class FailurePeriod(FailureCounts):
    start: datetime = Field(description="Start of the hour or the UTC day.")


class FailureAddress(FailureCounts):
    address: str = Field(description="Client address; an IPv6 one is counted as its /64.")


class FailureAccount(FailureCounts):
    user_id: uuid.UUID
    email: str
    full_name: str | None
    is_active: bool


class SignInFailuresOut(BaseModel):
    generated_at: datetime
    days: int
    period: Literal["hour", "day"] = Field(description="What one entry of `periods` covers.")
    window_start: datetime
    retention_days: int = Field(description="How long the counts are kept.")
    totals: FailureCounts
    unknown_account: int = Field(description="Attempts on an address that belongs to no account.")
    unresolved_account: int = Field(
        description=(
            "Attempts whose account was not looked up, because more accounts were tried at once "
            "than one process keeps."
        )
    )
    periods: list[FailurePeriod] = Field(description="Oldest first, without gaps.")
    addresses: list[FailureAddress] = Field(description="Those with the most attempts, first.")
    address_count: int = Field(description="Client addresses with counts in the window.")
    other_addresses: int = Field(
        description="Attempts from client addresses without counts of their own."
    )
    accounts: list[FailureAccount] = Field(description="Those with the most attempts, first.")
    account_count: int = Field(description="Accounts with counts in the window.")
    other_accounts: int = Field(
        description=(
            "Attempts on accounts without counts of their own, or whose counts were deleted with "
            "the account."
        )
    )


__all__ = [
    "FailureAccount",
    "FailureAddress",
    "FailureCounts",
    "FailurePeriod",
    "SignInFailuresOut",
]
