# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-11: the vocabularies the findings list and the two judging paths
share, imported from each place they live (hardening rule 2)."""

from __future__ import annotations

from typing import get_args

from models import SecurityFinding
from models import security_finding_vocab as vocab
from schemas.security_finding_read import SecurityFindingItem


def test_observed_by_in_the_api_is_the_vocabulary() -> None:
    annotation = SecurityFindingItem.model_fields["observed_by"].annotation
    (literal,) = get_args(annotation)
    assert set(get_args(literal)) == set(vocab.OBSERVED_BY_VALUES)


def test_one_portal_tool_family_everywhere() -> None:
    from integrations.sarif.targets import normalize_tool_family
    from services import sca_portal_judgment, security_finding_ingest
    from services.security_check_baseline_source import PORTAL_TOOL_FAMILY

    assert PORTAL_TOOL_FAMILY == security_finding_ingest.PORTAL_TOOL_FAMILY
    assert PORTAL_TOOL_FAMILY == sca_portal_judgment.TOOL_FAMILY
    # No upload can name a unit of the portal's: every upload's family is
    # normalized, and the portal's is not a normalized name.
    assert normalize_tool_family(PORTAL_TOOL_FAMILY) != PORTAL_TOOL_FAMILY


def test_both_paths_own_the_same_columns_of_a_row_they_judge() -> None:
    """The upload's upsert leaves these to the portal on a row the portal
    judges; the portal's upsert writes them there. One list, two writers."""
    from services.sca_identity_link import _identity_upsert
    from services.security_check_ingest_service import _JUDGE_OWNED_COLUMNS

    written = {
        key
        for key, _ in _identity_upsert(portal_judged=True)._post_values_clause.update_values_to_set
    }
    assert set(_JUDGE_OWNED_COLUMNS) <= written
    assert set(_JUDGE_OWNED_COLUMNS) <= set(SecurityFinding.__table__.c.keys())
    # The upload's own observation is never the portal's to write.
    assert not {"location_uri", "raw_inputs", "tool_fingerprints"} & written
    assert not {"location_uri", "raw_inputs", "tool_fingerprints"} & set(_JUDGE_OWNED_COLUMNS)
