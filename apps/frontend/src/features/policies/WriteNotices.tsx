// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** What a policy editor says after a write that was not applied. */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Notice } from "@/components/primer/Notice";
import type { WriteRefusal } from "@/lib/policyWrite";

/** A second person has to approve: nothing changed yet. */
export function WriteRequestedNotice({ testId }: { testId: string }) {
  const { t } = useTranslation("policies");
  return (
    <Notice tone="info" data-testid={testId}>
      <span className="block">{t("write.requested")}</span>
      <Link to="/approvals?tab=changes" className="text-brand underline">
        {t("write.view_requests")}
      </Link>
    </Notice>
  );
}

export function WriteRefusedNotice({
  reason,
  testId,
}: {
  reason: WriteRefusal;
  testId: string;
}) {
  const { t } = useTranslation("policies");
  return (
    <Notice tone="error" data-testid={testId} data-error={reason}>
      {t(`write.refusal.${reason}`)}
    </Notice>
  );
}
