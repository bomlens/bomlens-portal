// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { TFunction } from "i18next";

/** The sentence for a skip reason. `unexpected:<Exception>` carries its type. */
export function skippedReasonText(reason: string, t: TFunction): string {
  const unexpected = /^unexpected:(.*)$/s.exec(reason);
  if (unexpected) {
    return t("admin:admin.tasks.reason.unexpected", { type: unexpected[1] });
  }
  return t(`admin:admin.tasks.reason.${reason}`, {
    defaultValue: t("admin:admin.tasks.reason.other", { reason }),
  });
}
