// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Fragment, type HTMLAttributes, type ReactNode } from "react";

import { PageTitle, Subtitle } from "@/components/primer/typography";
import { useDocumentTitle } from "@/hooks/useDocumentTitle";
import { cn } from "@/lib/utils";

/** Allow `data-*` attributes (e.g. `data-testid`) on forwarded prop bags. */
type DataAttributes = { [key: `data-${string}`]: string | number | boolean };

/**
 * PageHeader, the one page-header pattern (design-system principle 11, the
 * BomLens ResultHeader): an `h1`, an optional sentence under it, one meta line
 * of facts separated by middle dots, and secondary actions on the right. A
 * screen has at most one primary button, and it is usually not here.
 *
 * The meta line is muted small text with tabular numbers. Pass `meta` as an
 * array and each item becomes one entry with a dot between them ("Projects
 * 42 · Updated 2 min ago"); pass a single node and it is the whole line. Put
 * each number in its own node (`<span>{count}</span>`), so the narrow-screen
 * gate can widen it.
 *
 * Until DA-1 there were two archetypes: a 48 px `bar` row for five dense
 * pages and this stacked header for the rest. The bar is gone; those pages
 * now render the same pattern, with their meta (the Dashboard's "last
 * updated") on the meta line. The `actions` slot is caller-owned markup, so
 * harness `data-testid`s on buttons and meta survive.
 *
 * Chrome is `bg-background` + `border-b`: the canvas with a hairline divider.
 */
export interface PageHeaderProps {
  /** Already-translated page title (rendered as the single H1). */
  title: ReactNode;
  /** Optional muted sentence under the title. */
  description?: ReactNode;
  /**
   * The meta line under the title. An array is joined with middle dots;
   * empty entries (`null`, `false`, `""`) are dropped with their dot.
   */
  meta?: ReactNode | readonly ReactNode[];
  /** Optional right-aligned slot for secondary actions. */
  actions?: ReactNode;
  /** Class overrides for the `<header>` element. */
  className?: string;
  /** Test id forwarded to the `<header>` root; the meta line gets `<id>-meta`. */
  "data-testid"?: string;
  /** Extra props (e.g. `data-testid`) forwarded to the H1 title element. */
  titleProps?: HTMLAttributes<HTMLHeadingElement> & DataAttributes;
  /** Extra props forwarded to the subtitle element. */
  descriptionProps?: HTMLAttributes<HTMLParagraphElement> & DataAttributes;
  /**
   * What the browser tab should say, when `title` alone will not do: a title
   * that is markup rather than a string, or one that should carry a record's
   * name ("payments-api · Vulnerabilities"). A string `title` names the tab on its
   * own, so most callers pass nothing here.
   *
   * Pass `null` for a screen that must not touch the tab title.
   */
  documentTitle?: string | null;
}

function isPresent(node: ReactNode): boolean {
  return node !== null && node !== undefined && node !== false && node !== "";
}

export function PageHeader({
  title,
  description,
  meta,
  actions,
  className,
  "data-testid": testId,
  titleProps,
  descriptionProps,
  documentTitle,
}: PageHeaderProps) {
  // Every page header knows its own name, so the tab can be named from here
  // rather than by asking each screen to remember. `undefined` means "use the
  // title if it is a plain string"; `null` opts out entirely.
  const resolvedTitle =
    documentTitle === undefined
      ? typeof title === "string"
        ? title
        : null
      : documentTitle;
  useDocumentTitle(resolvedTitle);

  const metaItems = (Array.isArray(meta) ? meta : [meta]).filter(isPresent);

  return (
    <header
      data-testid={testId}
      className={cn("border-b bg-background px-6 py-4", className)}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <PageTitle {...titleProps}>{title}</PageTitle>
          {description ? (
            <Subtitle className="mt-1" {...descriptionProps}>
              {description}
            </Subtitle>
          ) : null}
          {metaItems.length > 0 ? (
            <div
              className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground tabular-nums"
              data-testid={testId ? `${testId}-meta` : undefined}
            >
              {metaItems.map((item, i) => (
                <Fragment key={i}>
                  {i > 0 ? <span aria-hidden="true">·</span> : null}
                  {item}
                </Fragment>
              ))}
            </div>
          ) : null}
        </div>
        {actions ? (
          <div className="flex shrink-0 items-center gap-2">{actions}</div>
        ) : null}
      </div>
    </header>
  );
}
