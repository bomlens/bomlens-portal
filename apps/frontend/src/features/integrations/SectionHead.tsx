// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";

interface Props {
  title: ReactNode;
  /** One muted line under the title. Omitted when there is nothing to add. */
  description?: ReactNode;
  descriptionTestId?: string;
  /** A button on the right, wrapping under the title on a narrow screen. */
  action?: ReactNode;
}

/**
 * The head of a section on the Integrations page: service accounts, API keys
 * and webhook URLs. One shape for all three, so the sections read as parts
 * of one page: an h2 at the section-title size, an optional muted line, and
 * the section's own button on the right.
 */
export function SectionHead({ title, description, descriptionTestId, action }: Props) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h2 className="text-base font-semibold">{title}</h2>
        {description ? (
          <p className="text-xs text-muted-foreground" data-testid={descriptionTestId}>
            {description}
          </p>
        ) : null}
      </div>
      {action}
    </div>
  );
}
