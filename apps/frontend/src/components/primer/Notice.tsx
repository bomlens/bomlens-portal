// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * An inline message box: an error, a confirmation, a note.
 *
 * Replaces the shadcn Alert and is drawn like a Banner
 * (components/primer/Banner.tsx): default text, the tone on the border and the
 * icon. Colour is never the only signal, so every tone carries an icon. An
 * error keeps the page's own surface with a red icon, because red marks the
 * message and does not fill the box (design-system principle 7). Warning, info
 * and success keep a light tint of their status token in the light theme and
 * the card surface in the dark theme. Errors use role="alert" so they are
 * announced at once; the rest use role="status".
 */
import {
  AlertIcon,
  CheckCircleIcon,
  InfoIcon,
  StopIcon,
  type Icon,
} from "@primer/octicons-react";
import type { HTMLAttributes, ReactNode } from "react";

import { cn } from "@/lib/utils";

export type NoticeTone = "error" | "success" | "info" | "warning";

const TONE: Record<NoticeTone, { icon: Icon; box: string; mark: string }> = {
  error: {
    icon: StopIcon,
    box: "border-border bg-card",
    mark: "text-status-danger-foreground",
  },
  success: {
    icon: CheckCircleIcon,
    box: "border-status-success-border bg-status-success-subtle dark:bg-card",
    mark: "text-status-success-foreground",
  },
  info: {
    icon: InfoIcon,
    box: "border-status-info-border bg-status-info-subtle dark:bg-card",
    mark: "text-status-info-foreground",
  },
  warning: {
    icon: AlertIcon,
    box: "border-status-warning-border bg-status-warning-subtle dark:bg-card",
    mark: "text-status-warning-foreground",
  },
};

interface NoticeProps extends Omit<HTMLAttributes<HTMLDivElement>, "title"> {
  tone?: NoticeTone;
  children: ReactNode;
}

export function Notice({ tone = "info", className, children, ...rest }: NoticeProps) {
  const { icon: ToneIcon, box, mark } = TONE[tone];
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cn("flex items-start gap-2 rounded-md border px-3 py-2.5 text-sm text-foreground", box, className)}
      {...rest}
    >
      <ToneIcon size={16} className={cn("mt-0.5 shrink-0", mark)} aria-hidden="true" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}
