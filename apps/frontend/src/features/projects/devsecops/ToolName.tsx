// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { cn } from "@/lib/utils";

interface Props {
  /** The tool and its version, or the self-scan label. */
  text: string;
  /** `block` in a table cell, `inline` inside a line of other details. */
  display?: "block" | "inline";
  className?: string;
}

/**
 * A scanner name on one line. A long name with its version used to wrap over
 * three lines and stretch its table row; it is cut with an ellipsis instead,
 * and the full text is in the tooltip and the accessible name.
 */
export function ToolName({ text, display = "block", className }: Props) {
  if (!text.trim()) return null;
  return (
    <span
      className={cn(
        "max-w-48 truncate whitespace-nowrap font-mono",
        display === "block" ? "block" : "inline-block align-bottom",
        className,
      )}
      title={text}
      data-testid="devsecops-tool-name"
    >
      {text}
    </span>
  );
}
