// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { cn } from "@/lib/utils";

import { MATURITY_BUCKET_STYLE, projectBucket } from "./vocabulary";

/** Level 4 has no rule yet, so the meter's last segment is never filled. */
const SEGMENTS = [1, 2, 3, 4] as const;

interface Props {
  maturity: { level: 1 | 2 | 3; not_applicable_in_level: readonly unknown[] };
  /** `band` for the maturity line, `cell` for a matrix row. */
  size?: "band" | "cell";
}

/**
 * The four segment maturity meter. The filled segments take the colour of the
 * project's bucket in the maturity distribution bar (MATURITY_BUCKET_STYLE),
 * so a project reads the same in the matrix, on its DevSecOps tab and in the
 * bar: neutral at level 1, the success tokens above it, never the accent
 * (design-system principle 6). It is decoration; the level name next to it
 * carries the meaning.
 */
export function MaturityMeter({ maturity, size = "band" }: Props) {
  const bucket = projectBucket(maturity);
  const fill = MATURITY_BUCKET_STYLE[bucket].color;
  return (
    <span
      aria-hidden
      className={cn("flex", size === "band" ? "gap-1" : "gap-0.5")}
      data-testid="maturity-meter"
      data-bucket={bucket}
    >
      {SEGMENTS.map((segment) => {
        const filled = segment <= maturity.level;
        return (
          <span
            key={segment}
            data-filled={filled}
            className={cn(
              "rounded-sm",
              size === "band" ? "h-2 w-6" : "h-1.5 w-4",
              filled ? null : "bg-muted",
            )}
            style={filled ? { backgroundColor: fill } : undefined}
          />
        );
      })}
    </span>
  );
}
