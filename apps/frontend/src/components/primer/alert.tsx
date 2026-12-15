// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { StopIcon } from "@primer/octicons-react";
import { cva, type VariantProps } from "class-variance-authority";
import {
  Children,
  forwardRef,
  isValidElement,
  type HTMLAttributes,
  type ReactNode,
} from "react";

import { cn } from "@/lib/utils";

/**
 * An inline message box with a title and description slots.
 *
 * Same call shape as the shadcn Alert it replaces, and drawn like a Banner
 * (components/primer/Banner.tsx): default text on the box, the tone on the
 * border and the icon. `destructive` is the error tone. It keeps the page's own
 * surface and border with a red icon, because red marks the message and does
 * not fill the box (design-system principle 7); when the caller passes no icon
 * it gets one, so the error is never told by colour alone. Warning, info and
 * success keep a light tint in the light theme and the card surface in the
 * dark theme. Any icon passed as the first child is placed in the left gutter.
 */
const alertVariants = cva(
  "relative w-full rounded-md border px-4 py-3 text-sm [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-4 [&>svg~*]:pl-7",
  {
    variants: {
      variant: {
        default: "bg-background text-foreground [&>svg]:text-foreground",
        destructive:
          "border-border bg-card text-foreground [&>svg]:text-status-danger-foreground",
        warning:
          "border-status-warning-border bg-status-warning-subtle text-foreground dark:bg-card [&>svg]:text-status-warning-foreground",
        info: "border-status-info-border bg-status-info-subtle text-foreground dark:bg-card [&>svg]:text-status-info-foreground",
        success:
          "border-status-success-border bg-status-success-subtle text-foreground dark:bg-card [&>svg]:text-status-success-foreground",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export const Alert = forwardRef<
  HTMLDivElement,
  HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>
>(({ className, variant, children, ...props }, ref) => (
  <div
    ref={ref}
    role="alert"
    className={cn(alertVariants({ variant }), className)}
    {...props}
  >
    {variant === "destructive" && !hasIcon(children) ? (
      <StopIcon size={16} aria-hidden="true" />
    ) : null}
    {children}
  </div>
));
Alert.displayName = "Alert";

/**
 * Whether the caller placed an icon among the children. Anything that is not
 * the title, the description, text or a plain element counts as one: the
 * callers pass an octicon there and nothing else.
 */
function hasIcon(children: ReactNode): boolean {
  return Children.toArray(children).some(
    (child) =>
      isValidElement(child) &&
      typeof child.type !== "string" &&
      child.type !== AlertTitle &&
      child.type !== AlertDescription,
  );
}

export const AlertTitle = forwardRef<
  HTMLParagraphElement,
  HTMLAttributes<HTMLHeadingElement>
>(({ className, ...props }, ref) => (
  <h5
    ref={ref}
    className={cn("mb-1 font-semibold leading-none tracking-tight", className)}
    {...props}
  />
));
AlertTitle.displayName = "AlertTitle";

export const AlertDescription = forwardRef<
  HTMLParagraphElement,
  HTMLAttributes<HTMLParagraphElement>
>(({ className, ...props }, ref) => (
  <div
    ref={ref}
    className={cn("text-sm [&_p]:leading-relaxed", className)}
    {...props}
  />
));
AlertDescription.displayName = "AlertDescription";
