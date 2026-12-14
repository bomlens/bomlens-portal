// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";

import type { CheckType } from "./vocabulary";

/**
 * Checks that received uploads but have no active baseline upload key
 * (`baseline_key_missing_check_types`). Only a baseline run resolves a
 * finding, so their findings stay open until a Group Admin designates a key
 * in the CI integration view.
 */
export function BaselineKeyBanner({
  checks,
  canManage,
  onOpenCi,
}: {
  checks: CheckType[];
  canManage: boolean;
  onOpenCi: () => void;
}) {
  const { t } = useTranslation("devsecops");
  if (checks.length === 0) return null;
  return (
    <Notice
      tone="warning"
      data-testid="findings-baseline-key-banner"
      data-checks={checks.join(",")}
    >
      <span className="block">
        {t("findings.baseline_key.text", {
          count: checks.length,
          checks: checks.map((check) => t(`check.${check}`)).join(", "),
        })}
      </span>
      {canManage ? (
        <Button
          type="button"
          size="sm"
          variant="link"
          onClick={onOpenCi}
          data-testid="findings-baseline-key-open-ci"
        >
          {t("findings.baseline_key.designate")}
        </Button>
      ) : (
        <span className="block">{t("findings.baseline_key.ask")}</span>
      )}
    </Notice>
  );
}
