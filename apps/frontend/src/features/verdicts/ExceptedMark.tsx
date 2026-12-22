// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The mark of findings an exception released from a gate or a verdict. */
import { ShieldCheckIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

export function ExceptedMark({ count }: { count: number }) {
  const { t } = useTranslation("devsecops");
  if (count <= 0) return null;
  return (
    <span
      className="inline-flex items-center gap-1 text-xs text-muted-foreground"
      data-testid="verdict-excepted"
      data-count={count}
    >
      <ShieldCheckIcon size={12} aria-hidden />
      {t("verdicts.excepted", { count })}
    </span>
  );
}
