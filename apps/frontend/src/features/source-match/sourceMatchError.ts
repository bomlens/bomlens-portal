// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { TFunction } from "i18next";

import "@/features/source-match/sourceMatchLocale";
import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";

/**
 * A refused write in the reader's language. The server names the reason of a
 * 409 and the field of a 422; a 412 means that somebody else saved first.
 */
export function sourceMatchErrorMessage(err: unknown, t: TFunction): string {
  if (err instanceof ProblemError) {
    const problem = err.problem as Record<string, unknown> | null;
    const known =
      err.status === 412 ? "stale" : (problem?.reason ?? problem?.field ?? null);
    if (typeof known === "string") {
      const said = t(`source_match:errors.${known}`, { defaultValue: "" });
      if (said) return said;
    }
  }
  return problemMessage(err, t, { action: "source_match:errors.failed" });
}
