// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { Notice } from "@/components/primer/Notice";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import type { TeamScopedRole } from "@/features/projects/api/projectDetailApi";
import { useAbout } from "@/features/about/api/useAbout";
import { VerdictsView } from "@/features/verdicts/VerdictsView";
import { useDemoMode } from "@/hooks/useDemoMode";
import { problemMessage } from "@/lib/problemMessage";
import type { ProjectVerdictCutover } from "@/lib/projectsApi";
import { useAuthStore } from "@/stores/authStore";

import { useSecuritySummary } from "./api";
import { CiView } from "./CiView";
import { EvidenceView } from "./EvidenceView";
import { EXCEPTION_PARAM, EXCEPTIONS_PARAM } from "./exceptionsApi";
import { FINDING_PARAM, type FindingsAvailability } from "./findingsApi";
import { FindingsView } from "./FindingsView";
import { GATE_CHECK_PARAM, GATE_SEVERITY_PARAM } from "./gateFilter";
import { HOLDS_PARAM } from "./holdsApi";
import { PostureView } from "./PostureView";

type View = "posture" | "findings" | "ci" | "evidence" | "verdicts";

function readView(value: string | null): View {
  return value === "ci" ||
    value === "evidence" ||
    value === "findings" ||
    value === "verdicts"
    ? value
    : "posture";
}

/** The DevSecOps tab. The sub view lives in `?view=` so a link keeps it. */
export function DevSecOpsTab({
  projectId,
  role,
  defaultBranch,
  groupId = null,
  archived = false,
  verdictCutover = null,
}: {
  projectId: string;
  /** The caller's role on this project; undefined until it is known. */
  role: TeamScopedRole | undefined;
  defaultBranch: string | null;
  /** The project's group: its Group Admins decide exceptions. */
  groupId?: string | null;
  /** An archived project takes no new exception request. */
  archived?: boolean;
  /** Where each package check's verdicts live (`verdict_cutover` of the project). */
  verdictCutover?: ProjectVerdictCutover[] | null;
}) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const view = readView(params.get("view"));
  const summary = useSecuritySummary(projectId);
  const { demoReadOnly } = useDemoMode();
  const currentUserId = useAuthStore((s) => s.user?.id ?? null);
  const canSeeKeys = role != null && role !== "viewer";
  const canManage =
    !demoReadOnly && (role === "group_admin" || role === "super_admin");
  const canWriteFindings = !demoReadOnly && role != null && role !== "viewer";
  // `/v1/about` says whether this server turned findings on
  // (SECURITY_FINDING_STATES_ENABLED). The sub view is offered only then; a
  // link straight to `?view=findings` still opens the view, which explains.
  const about = useAbout();
  const findings: FindingsAvailability = about.isSuccess
    ? about.data.features?.security_finding_states === true
      ? "on"
      : "off"
    : about.isError
      ? "unknown"
      : "pending";
  const findingsOffered = findings === "on" || view === "findings";
  // GATE_VERDICTS_ENABLED: offered only when `/v1/about` says so; a link to
  // `?view=verdicts` still opens the view, which explains.
  const verdicts = about.data?.features?.gate_verdicts === true;
  const verdictsAvailable = about.isSuccess || about.isError ? verdicts : undefined;
  const verdictsOffered = verdicts || view === "verdicts";

  function setView(next: View) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (next === "posture") merged.delete("view");
        else merged.set("view", next);
        if (next !== "findings") {
          merged.delete(FINDING_PARAM);
          merged.delete(HOLDS_PARAM);
          merged.delete(EXCEPTIONS_PARAM);
          merged.delete(EXCEPTION_PARAM);
          merged.delete(GATE_CHECK_PARAM);
          merged.delete(GATE_SEVERITY_PARAM);
        }
        return merged;
      },
      { replace: false },
    );
  }

  return (
    <div
      className="space-y-4 p-4 sm:p-6"
      data-testid="devsecops-tab"
      data-findings={findings}
    >
      <SegmentedControl<View>
        aria-label={t("view.label")}
        value={view}
        onChange={setView}
        options={[
          {
            value: "posture",
            label: t("view.posture"),
            testId: "devsecops-view-posture",
          },
          ...(findingsOffered
            ? [
                {
                  value: "findings" as const,
                  label: t("view.findings"),
                  testId: "devsecops-view-findings",
                },
              ]
            : []),
          ...(verdictsOffered
            ? [
                {
                  value: "verdicts" as const,
                  label: t("view.verdicts"),
                  testId: "devsecops-view-verdicts",
                },
              ]
            : []),
          { value: "ci", label: t("view.ci"), testId: "devsecops-view-ci" },
          {
            value: "evidence",
            label: t("view.evidence"),
            testId: "devsecops-view-evidence",
          },
        ]}
      />
      {/* The evidence and findings views read their own endpoints and do not
          wait on the check summary. */}
      {view === "verdicts" ? (
        <VerdictsView projectId={projectId} available={verdictsAvailable} />
      ) : view === "evidence" ? (
        <EvidenceView projectId={projectId} />
      ) : view === "findings" ? (
        <FindingsView
          projectId={projectId}
          canWrite={canWriteFindings}
          canManage={canManage}
          isSuperAdmin={role === "super_admin"}
          availability={findings}
          groupId={groupId}
          archived={archived}
          currentUserId={currentUserId}
          verdictCutover={verdictCutover}
        />
      ) : summary.isLoading ? (
        <div
          className="space-y-2"
          aria-busy="true"
          data-testid="devsecops-loading"
        >
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-64 w-full" />
        </div>
      ) : summary.isError || !summary.data ? (
        <Notice tone="error">
          {problemMessage(summary.error, t, { action: "load_failed" })}
        </Notice>
      ) : view === "ci" ? (
        <CiView
          projectId={projectId}
          summary={summary.data}
          defaultBranch={defaultBranch}
          canSeeKeys={canSeeKeys}
          canManage={canManage}
        />
      ) : (
        <PostureView
          projectId={projectId}
          summary={summary.data}
          canManage={canManage}
          canRetire={canManage && findings === "on"}
        />
      )}
    </div>
  );
}
