// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The service routes exist only while `SERVICES_ENABLED` is on (`/v1/about`,
 * `features.services`). Off, or unreadable, they answer as an unknown path.
 */
import type { ReactNode } from "react";

import { Skeleton } from "@/components/primer/Skeleton";
import { useAbout } from "@/features/about/api/useAbout";
import { NotFoundPage } from "@/pages/NotFoundPage";

export function ServicesGate({ children }: { children: ReactNode }) {
  const about = useAbout();
  if (about.isPending) {
    return (
      <div className="space-y-4 p-6" aria-busy="true">
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }
  if (about.data?.features?.services !== true) return <NotFoundPage />;
  return <>{children}</>;
}
