// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** What to say about a component that only a source match gives the license. */
export const sourceMatchKey = (component: { source_match_reviewed?: true }) =>
  component.source_match_reviewed
    ? "licenses.drawer.affected.source_match_reviewed"
    : "licenses.drawer.affected.source_match";
