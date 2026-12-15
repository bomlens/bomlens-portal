// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

interface TabSectionProps {
  title: string;
  description: string;
  testId: string;
  /**
   * `reading` keeps the content at a reading width (42rem), for forms: a text
   * input stretched across a wide screen is hard to scan. `full` lets a table
   * or list use the rest of the row.
   */
  width?: "reading" | "full";
  "data-configured"?: string;
  children: ReactNode;
}

/**
 * One section of a project tab that is a stack of settings-like sections
 * (Settings, Remediation). The tab runs the full width like the other tabs;
 * a section puts its title and help on the left and its content on the
 * right. Below `lg` the title sits above the content. Every such section
 * uses this, so they line up across tabs.
 */
export function TabSection({
  title,
  description,
  testId,
  width = "reading",
  children,
  ...rest
}: TabSectionProps) {
  return (
    <section
      className={cn(
        "grid grid-cols-1 gap-4 border-t pt-6 lg:gap-8",
        width === "reading"
          ? "lg:grid-cols-[16rem_minmax(0,42rem)]"
          : "lg:grid-cols-[16rem_minmax(0,1fr)]",
      )}
      data-testid={testId}
      {...rest}
    >
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="text-xs text-muted-foreground">{description}</p>
      </div>
      <div className="min-w-0 space-y-3">{children}</div>
    </section>
  );
}
