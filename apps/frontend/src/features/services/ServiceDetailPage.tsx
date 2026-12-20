// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** `/services/:serviceId`: one service, its projects, checks and history. */
import { LinkIcon, PencilIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";

import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";
import { useAuthStore } from "@/stores/authStore";

import {
  useOwnerAncestors,
  useService,
  useUnlinkProject,
  type LinkedProject,
  type ServiceDetail,
} from "./api";
import { ChecksMatrix } from "./ChecksMatrix";
import { Deployments } from "./Deployments";
import { serviceErrorMessage, serviceErrorToken } from "./errors";
import { History } from "./History";
import { LinkProjectDialog } from "./LinkProjectDialog";
import { canManageService, directRole } from "./permissions";
import { ServiceFormDialog } from "./ServiceFormDialog";
import { TopFindings } from "./TopFindings";

/** Projects the two cross-project sections read at most. */
const SECTION_PROJECT_CAP = 20;

function Section({
  title,
  testId,
  action,
  children,
}: {
  title: string;
  testId: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  const headingId = `${testId}-heading`;
  return (
    <section aria-labelledby={headingId} className="space-y-2" data-testid={testId}>
      <div className="flex items-center justify-between gap-3">
        <h2 id={headingId} className="text-sm font-semibold">
          {title}
        </h2>
        {action}
      </div>
      {children}
    </section>
  );
}

export function ServiceDetailPage() {
  const { serviceId = "" } = useParams();
  const { t } = useTranslation("services");
  const query = useService(serviceId);

  if (query.isPending) {
    return (
      <div className="space-y-4 p-6" aria-busy="true" data-testid="service-detail-loading">
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-32 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }
  if (query.isError) {
    // A hidden and a missing service answer the same 404.
    if (query.error instanceof ProblemError && [404, 422].includes(query.error.status)) {
      return <NotFoundPage />;
    }
    return (
      <div className="p-6">
        <Notice tone="error" data-testid="service-detail-error">
          <span>{problemMessage(query.error, t, { action: "services:detail.load_failed" })}</span>{" "}
          <Button type="button" size="sm" variant="outline" onClick={() => void query.refetch()}>
            {t("retry")}
          </Button>
        </Notice>
      </div>
    );
  }
  return <Detail service={query.data} />;
}

function Detail({ service }: { service: ServiceDetail }) {
  const { t } = useTranslation("services");
  const user = useAuthStore((s) => s.user);
  const features = useDeploymentFeatures();
  const cascade = features.group_cascade === true;
  const deployments = features.deployment_records === true;
  // Parents matter only for a Team Admin elsewhere with no role on the owner.
  const ancestors = useOwnerAncestors(
    service.owner_group_id,
    cascade &&
      !!user &&
      !directRole(user, service.owner_group_id) &&
      !!user.teams?.some((team) => team.role === "group_admin"),
  );
  const canManage = canManageService(
    user,
    service.owner_group_id,
    cascade ? (ancestors.data?.ancestors ?? []).map((a) => a.id) : [],
  );
  const [editing, setEditing] = useState(false);
  const [linking, setLinking] = useState(false);
  const [unlinking, setUnlinking] = useState<LinkedProject | null>(null);
  const unlink = useUnlinkProject(service.id);
  /** Set when the last unlink opened a change request instead of unlinking. */
  const [unlinkRequested, setUnlinkRequested] = useState(false);
  const projects = service.projects;
  const shown = projects.slice(0, SECTION_PROJECT_CAP);

  const attributes = [
    [t("field.owner_group"), service.owner_group_name],
    [t("field.owner_team"), service.owner_team ?? "-"],
    [t("field.exposure"), t(`exposure.${service.exposure}`)],
    [t("field.environment"), t(`environment.${service.environment}`)],
    [t("field.data_classification"), t(`classification.${service.data_classification}`)],
  ] as const;

  return (
    <div className="flex h-full flex-col" data-testid="service-detail" data-can-manage={canManage}>
      <PageHeader
        title={service.name}
        documentTitle={service.name}
        description={
          <Link to="/services" className="text-brand hover:underline">
            {t("detail.back")}
          </Link>
        }
        actions={
          canManage ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setEditing(true)}
              data-testid="service-edit"
            >
              <PencilIcon size={16} />
              {t("detail.edit")}
            </Button>
          ) : null
        }
      />
      <div className="flex-1 space-y-6 overflow-y-auto p-4 sm:p-6">
        <dl className="flex flex-wrap gap-x-8 gap-y-2 text-sm" data-testid="service-attributes">
          {attributes.map(([label, value]) => (
            <div key={label}>
              <dt className="text-xs text-muted-foreground">{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
        {!canManage ? (
          <p className="text-xs text-muted-foreground" data-testid="service-read-only">
            {t("detail.read_only")}
          </p>
        ) : null}

        <Section
          title={t("detail.projects_title", { count: projects.length })}
          testId="service-projects"
          action={
            canManage ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setLinking(true)}
                data-testid="service-link"
              >
                <LinkIcon size={16} />
                {t("detail.link_project")}
              </Button>
            ) : null
          }
        >
          {projects.length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="service-projects-empty">
              {t(canManage ? "detail.no_projects" : "detail.no_visible_projects")}
            </p>
          ) : (
            <ul className="divide-y rounded-md border">
              {projects.map((project) => (
                <li
                  key={project.id}
                  className="flex h-10 items-center justify-between gap-2 px-3 text-sm"
                  data-testid="service-project-row"
                  data-project-id={project.id}
                >
                  <Link to={`/projects/${project.id}`} className="truncate text-brand hover:underline">
                    {project.name}
                  </Link>
                  {canManage ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      aria-label={t("detail.unlink_named", { name: project.name })}
                      onClick={() => {
                        unlink.reset();
                        setUnlinkRequested(false);
                        setUnlinking(project);
                      }}
                      data-testid="service-unlink"
                    >
                      {t("detail.unlink")}
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </Section>

        {shown.length > 0 ? (
          <>
            {projects.length > shown.length ? (
              <Notice data-testid="service-projects-capped">
                {t("detail.capped", { shown: shown.length, total: projects.length })}
              </Notice>
            ) : null}
            <Section title={t("checks.title")} testId="service-checks-section">
              <ChecksMatrix projects={shown} />
            </Section>
            <Section title={t("findings.title")} testId="service-findings-section">
              <TopFindings serviceId={service.id} projects={shown} />
            </Section>
          </>
        ) : null}

        {deployments ? (
          <Section title={t("deployments.title")} testId="service-deployments-section">
            <Deployments serviceId={service.id} />
          </Section>
        ) : null}

        <Section title={t("history.title")} testId="service-history-section">
          <History serviceId={service.id} ownerGroupId={service.owner_group_id} />
        </Section>
      </div>

      {editing ? (
        <ServiceFormDialog
          service={service}
          onClose={() => setEditing(false)}
          onSaved={() => setEditing(false)}
        />
      ) : null}
      {linking ? (
        <LinkProjectDialog
          serviceId={service.id}
          linkedIds={new Set(projects.map((p) => p.id))}
          onClose={() => setLinking(false)}
        />
      ) : null}
      {unlinking ? (
        <PrimerDialog
          open
          onOpenChange={(open) => !open && setUnlinking(null)}
          title={t("unlink.title")}
          description={t("unlink.description", { name: unlinking.name })}
          testId="service-unlink-dialog"
        >
          <div className="space-y-3">
            {unlinkRequested && !unlink.isError ? (
              <Notice tone="info" data-testid="service-unlink-requested">
                {t("unlink.requested")}
              </Notice>
            ) : null}
            {unlink.isError ? (
              <Notice tone="error" data-error={serviceErrorToken(unlink.error, "unlink") ?? "other"}>
                {serviceErrorMessage(unlink.error, t, "unlink")}
              </Notice>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setUnlinking(null)}>
                {t("form.cancel")}
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={unlink.isPending}
                data-testid="service-unlink-confirm"
                onClick={() => {
                  setUnlinkRequested(false);
                  unlink.mutate(unlinking.id, {
                    // A change request unlinks nothing: the dialog stays open.
                    onSuccess: (result) =>
                      result.outcome === "requested"
                        ? setUnlinkRequested(true)
                        : setUnlinking(null),
                  });
                }}
              >
                {t("unlink.confirm")}
              </Button>
            </div>
          </div>
        </PrimerDialog>
      ) : null}
    </div>
  );
}
