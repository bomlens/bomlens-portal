// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Fragment } from "react";

import { cn } from "@/lib/utils";

interface Props {
  path: string;
  className?: string;
  "data-testid"?: string;
}

/**
 * A file path that wraps after a slash rather than in the middle of a name.
 * A `<wbr>` after each slash offers the break; `break-words` breaks inside a
 * segment only when one segment alone is wider than the column, where
 * `break-all` used to cut every path at whatever character reached the edge.
 * The text (and so copy and paste) is the path unchanged.
 */
export function PathText({ path, className, "data-testid": testId }: Props) {
  const parts = path.split("/");
  return (
    <span className={cn("break-words font-mono", className)} data-testid={testId}>
      {parts.map((part, i) => (
        <Fragment key={i}>
          {part}
          {i < parts.length - 1 ? (
            <>
              /<wbr />
            </>
          ) : null}
        </Fragment>
      ))}
    </span>
  );
}
