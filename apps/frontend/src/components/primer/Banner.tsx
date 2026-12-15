// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * A notice above the content of a screen: Primer's Banner, used the way
 * BomLens uses it. A title line, a short description, and optionally the long
 * text behind a "Details" toggle, so the first screen stays short.
 *
 * When a screen has several notices of one kind (three scan steps that did not
 * finish), it draws one Banner whose title names the kind and whose
 * description holds one line per notice, rather than three boxes of equal
 * weight. `BannerItem` is that line.
 *
 * Colours (src/primer.css): a critical banner has the page's own surface and
 * border, and the danger colour only on its icon (design-system principle 7: no
 * surface is filled with a meaning colour). Warning, info and success keep a
 * light tint of their status token in the light theme and the card surface in
 * the dark theme, where the tints read as a dark patch. The icon and the title
 * carry the meaning, never the colour alone.
 */
import { Banner as PrimerBanner } from "@primer/react";
import type { HTMLAttributes, ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { cn } from "@/lib/utils";

export type BannerTone = "critical" | "warning" | "info" | "success";

interface Props extends Omit<HTMLAttributes<HTMLElement>, "title" | "children"> {
  tone?: BannerTone;
  /** The one-line title. Required: it is also the banner's accessible name. */
  title: ReactNode;
  /** The short description under the title. */
  children?: ReactNode;
  /** Long text, folded behind a toggle until the reader asks for it. */
  details?: ReactNode;
  /** The toggle's label. Defaults to "Details". */
  detailsLabel?: string;
  /** Links or buttons, on one wrapping row under the description. */
  actions?: ReactNode;
  "data-testid"?: string;
}

export function Banner({
  tone = "info",
  title,
  children,
  details,
  detailsLabel,
  actions,
  className,
  role,
  ...rest
}: Props) {
  const { t } = useTranslation("common");
  const hasBody = children != null || details != null || actions != null;
  return (
    <PrimerBanner
      variant={tone}
      // A critical banner is announced at once; the rest are polite.
      role={role ?? (tone === "critical" ? "alert" : "status")}
      className={cn("app-banner", className)}
      {...rest}
    >
      {/* A paragraph, not a heading: a banner is not a section of the page's
          outline, and Primer only offers heading levels for the title. */}
      <PrimerBanner.Title as={"p" as "h2"}>{title}</PrimerBanner.Title>
      {hasBody ? (
        <PrimerBanner.Description>
          <div className="flex flex-col gap-1">
            {children}
            {actions ? (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">{actions}</div>
            ) : null}
            {details ? (
              <details className="group" data-testid="banner-details">
                <summary className="cursor-pointer rounded-sm text-sm underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                  {detailsLabel ?? t("banner.details")}
                </summary>
                <div className="mt-2 flex flex-col gap-2">{details}</div>
              </details>
            ) : null}
          </div>
        </PrimerBanner.Description>
      ) : null}
    </PrimerBanner>
  );
}

interface ItemProps extends HTMLAttributes<HTMLLIElement> {
  /** The notice's own title, in the semibold of a title line. */
  label: ReactNode;
  children?: ReactNode;
  "data-testid"?: string;
}

/** One notice inside a merged banner: its title and its short text, one line. */
export function BannerItem({ label, children, className, ...rest }: ItemProps) {
  return (
    <li className={cn("flex flex-wrap items-baseline gap-x-2", className)} {...rest}>
      <span className="font-semibold">{label}</span>
      {children}
    </li>
  );
}

/** The list that holds the `BannerItem`s of a merged banner. */
export function BannerItems({ children }: { children: ReactNode }) {
  return <ul className="m-0 flex list-none flex-col gap-1 p-0">{children}</ul>;
}
