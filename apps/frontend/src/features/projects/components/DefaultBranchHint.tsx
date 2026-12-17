// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * "Set the default branch" (stage 2b, D2b-6).
 *
 * A vulnerability verdict moves to the finding layer, where the default
 * branch scan resolves findings it no longer reports, only for a package
 * gate with at least one scan of the project's default branch. A project
 * whose main line is `master` while its default branch is left at `main`,
 * scanned only by CI, never has one, so its verdicts stay on the scan rows:
 * no automatic resolution, no recurrence count. The project API says so per
 * gate (`verdict_cutover[].needs_default_branch`); this tells the reader what
 * to change.
 *
 * The Overview shows it as a banner with a way to Settings; Settings shows
 * it beside the field. Renders nothing when no gate needs it.
 */
import { useTranslation } from "react-i18next";

import { Banner } from "@/components/primer/Banner";
import { Notice } from "@/components/primer/Notice";
import { gatesNeedingDefaultBranch } from "@/features/projects/lib/verdictView";
import type { ProjectPublic } from "@/lib/projectsApi";

interface Props {
  project: Pick<ProjectPublic, "verdict_cutover" | "default_branch"> | null | undefined;
  /** `banner` on the Overview, `inline` beside the Settings field. */
  variant: "banner" | "inline";
  /** The Overview's way to the Settings tab. */
  action?: React.ReactNode;
}

export function DefaultBranchHint({ project, variant, action }: Props) {
  const { t } = useTranslation("project_detail");
  const gates = gatesNeedingDefaultBranch(project);
  if (gates.length === 0) return null;

  const branch = project?.default_branch?.trim() || "main";
  const gateText = gates.map((gate) => t(`default_branch_hint.gate.${gate}`)).join(", ");
  const body = t("default_branch_hint.body", { branch, gates: gateText });

  if (variant === "inline") {
    return (
      <Notice
        tone="warning"
        data-testid="default-branch-hint"
        data-gates={gates.join(" ")}
      >
        {body}
      </Notice>
    );
  }
  return (
    <Banner
      tone="warning"
      title={t("default_branch_hint.title")}
      actions={action}
      data-testid="default-branch-hint"
      data-gates={gates.join(" ")}
    >
      {body}
    </Banner>
  );
}
