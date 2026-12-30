// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/source-match`: the match service of the deployment. Super admin only
 * (AdminLayout). The menu offers it where source scans can be matched; the page
 * itself always answers, so that a registration can still be deleted after the
 * scan engine was changed.
 */
import { FileCodeIcon } from "@primer/octicons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { useToast } from "@/components/primer/toast";
import "@/features/admin/adminLocale";
import { sourceMatchErrorMessage } from "@/features/source-match/sourceMatchError";
import "@/features/source-match/sourceMatchLocale";
import { problemMessage } from "@/lib/problemMessage";

import {
  adminSourceMatchKey,
  deleteRegistration,
  getSourceMatchAdmin,
  testRegistration,
  type NamedProjects,
  type ProbeOutcome,
  type SourceMatchAdmin,
  type SourceMatchRegistration,
} from "./api";
import { RegistrationDialog } from "./RegistrationDialog";

export function AdminSourceMatchPage() {
  const { t } = useTranslation("admin");
  const queryClient = useQueryClient();
  const { toast } = useToast();
  // The tag is the one of what the window was opened on.
  const [open, setOpen] = useState<{ what: "edit" | "delete"; etag: string } | null>(null);
  const query = useQuery({ queryKey: adminSourceMatchKey, queryFn: getSourceMatchAdmin });
  const data = query.data;

  function done(message: string) {
    setOpen(null);
    void queryClient.invalidateQueries({ queryKey: adminSourceMatchKey });
    toast(message, { tone: "success", key: "source-match" });
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto" data-testid="admin-source-match-page">
      <PageHeader
        title={t("admin.source_match.title")}
        description={t("admin.source_match.subtitle")}
      />
      <div className="space-y-4 px-6 py-4" aria-busy={query.isLoading}>
        {query.isLoading ? <Skeleton className="h-48 w-full" /> : null}
        {query.isError ? (
          <Notice tone="error" data-testid="source-match-error">
            {problemMessage(query.error, t, { action: "admin.source_match.load_failed" })}
          </Notice>
        ) : null}
        {data && !data.engine_supported ? (
          <Notice tone="warning" data-testid="source-match-unsupported">
            {t("admin.source_match.unsupported")}
          </Notice>
        ) : null}
        {data?.registration && data.paused !== false ? (
          <Notice tone="warning" data-testid="source-match-paused">
            {t(data.paused ? "admin.source_match.paused" : "admin.source_match.pause_unknown")}
          </Notice>
        ) : null}
        {data && !data.registration ? (
          <EmptyState
            icon={<FileCodeIcon size={24} />}
            title={t("admin.source_match.empty_title")}
            description={t("admin.source_match.empty")}
            action={
              data.engine_supported ? (
                <Button onClick={() => setOpen({ what: "edit", etag: data.etag })} data-testid="source-match-register">
                  {t("admin.source_match.action.register")}
                </Button>
              ) : undefined
            }
            data-testid="source-match-empty"
          />
        ) : null}
        {data?.registration ? (
          <Registered data={data} registration={data.registration} onOpen={(what) => setOpen({ what, etag: data.etag })} />
        ) : null}
      </div>
      {data && open?.what === "edit" ? (
        <RegistrationDialog
          current={data}
          onClose={() => {
            setOpen(null);
            // A refused save can mean that somebody else changed it.
            void queryClient.invalidateQueries({ queryKey: adminSourceMatchKey });
          }}
          onDone={() => done(t("admin.source_match.saved"))}
        />
      ) : null}
      {open?.what === "delete" ? (
        <DeleteDialog
          etag={open.etag}
          onClose={() => {
            setOpen(null);
            void queryClient.invalidateQueries({ queryKey: adminSourceMatchKey });
          }}
          onDone={(left) =>
            done(
              left > 0
                ? t("admin.source_match.deleted_left", { count: left })
                : t("admin.source_match.deleted"),
            )
          }
        />
      ) : null}
    </div>
  );
}

function Registered({
  data,
  registration,
  onOpen,
}: {
  data: SourceMatchAdmin;
  registration: SourceMatchRegistration;
  onOpen: (what: "edit" | "delete") => void;
}) {
  const { t } = useTranslation("admin");
  const last = data.last_match;
  return (
    <>
      <section className="rounded-md border bg-card" data-testid="source-match-registration">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
          <h2 className="text-sm font-semibold">{t("admin.source_match.registered")}</h2>
          <div className="flex gap-2">
            {data.engine_supported ? (
              <Button
                size="sm"
                variant="outline"
                onClick={() => onOpen("edit")}
                data-testid="source-match-edit"
              >
                {t("admin.source_match.action.edit")}
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="destructive"
              onClick={() => onOpen("delete")}
              data-testid="source-match-delete"
            >
              {t("admin.source_match.action.delete")}
            </Button>
          </div>
        </div>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 px-4 py-3 text-sm sm:grid-cols-[12rem_minmax(0,1fr)]">
          <Fact label={t("admin.source_match.fact.state")}>
            <span data-testid="source-match-state">
              {t(registration.enabled ? "admin.source_match.on" : "admin.source_match.off")}
            </span>
          </Fact>
          <Fact label={t("admin.source_match.fact.address")}>
            <span className="break-all font-mono text-xs">{registration.url}</span>
          </Fact>
          {registration.secret_name ? (
            <Fact label={t("admin.source_match.fact.secret")}>
              <span className="break-all font-mono text-xs">{registration.secret_name}</span>
            </Fact>
          ) : (
            <Fact label={t("admin.source_match.fact.key")}>
              {t(
                registration.has_api_key
                  ? "admin.source_match.key_stored"
                  : "admin.source_match.key_none",
              )}
            </Fact>
          )}
          <Fact label={t("admin.source_match.fact.apply_to")}>
            {t(`admin.source_match.form.apply_${registration.apply_to}`)}
          </Fact>
          <Fact label={t("admin.source_match.fact.agreed")}>
            <RelativeTime value={registration.agreed_at} />
          </Fact>
          <Fact label={t("admin.source_match.fact.last")}>
            {last ? (
              <span data-testid="source-match-last">
                <Link
                  to={`/scans/${last.scan_id}`}
                  className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {last.project_name}
                </Link>{" "}
                <RelativeTime value={last.at} />{" "}
                {t(`admin.source_match.last.${last.status}`)}
                {last.reason ? `. ${t(`source_match:identification.reason.${last.reason}`)}` : ""}
              </span>
            ) : (
              t("admin.source_match.last.none")
            )}
          </Fact>
        </dl>
        {data.uses_kubernetes_secret ? (
          <p className="border-t px-4 py-3 text-xs text-muted-foreground">
            {t("admin.source_match.test.kubernetes")}
          </p>
        ) : (
          <ConnectionTest />
        )}
      </section>

      <ProjectList what="unnamed" found={data.projects_matched_without_branch} />
      <ProjectList what="left_out" found={data.projects_without_branch} />
      <p className="text-xs text-muted-foreground">{t("admin.source_match.note")}</p>
    </>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  );
}

function ConnectionTest() {
  const { t } = useTranslation("admin");
  const [pending, setPending] = useState(false);
  const [found, setFound] = useState<{ outcome: ProbeOutcome; http_status: number | null }>();
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setPending(true);
    setFound(undefined);
    setError(null);
    try {
      setFound(await testRegistration());
    } catch (err) {
      setError(sourceMatchErrorMessage(err, t));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-2 border-t px-4 py-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button
          size="sm"
          variant="outline"
          disabled={pending}
          onClick={() => void run()}
          data-testid="source-match-test"
        >
          {t(pending ? "admin.source_match.test.running" : "admin.source_match.test.run")}
        </Button>
        <span className="text-xs text-muted-foreground">{t("admin.source_match.test.help")}</span>
      </div>
      {found ? (
        <Notice
          tone={found.outcome === "ok" ? "success" : "warning"}
          data-testid="source-match-test-result"
          data-outcome={found.outcome}
        >
          {t(`admin.source_match.test.outcome.${found.outcome}`, {
            status: found.http_status ?? "",
          })}
          {found.outcome === "ok" ? null : ` ${t("admin.source_match.test.elsewhere")}`}
        </Notice>
      ) : null}
      {error ? (
        <Notice tone="error" data-testid="source-match-test-error">
          {error}
        </Notice>
      ) : null}
    </div>
  );
}

function DeleteDialog({
  etag,
  onClose,
  onDone,
}: {
  etag: string;
  onClose: () => void;
  onDone: (left: number) => void;
}) {
  const { t } = useTranslation("admin");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setPending(true);
    setError(null);
    try {
      onDone(await deleteRegistration(etag));
    } catch (err) {
      setError(sourceMatchErrorMessage(err, t));
      setPending(false);
    }
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("admin.source_match.delete.title")}
      testId="source-match-delete-dialog"
    >
      <div className="space-y-3 text-sm">
        <p>{t("admin.source_match.delete.body")}</p>
        <p>{t("admin.source_match.delete.evidence")}</p>
        {error ? (
          <Notice tone="error" data-testid="source-match-delete-error">
            {error}
          </Notice>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t("admin.source_match.action.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={pending}
            onClick={() => void run()}
            data-testid="source-match-delete-confirm"
          >
            {t("admin.source_match.action.delete")}
          </Button>
        </div>
      </div>
    </PrimerDialog>
  );
}

/** Projects without a default branch: matched all the same, or left out. */
function ProjectList({ what, found }: { what: "unnamed" | "left_out"; found: NamedProjects }) {
  const { t } = useTranslation("admin");
  if (found.count === 0) return null;
  return (
    <section
      className="space-y-2 rounded-md border bg-card px-4 py-3 text-sm"
      data-testid={what === "unnamed" ? "source-match-unnamed" : "source-match-left-out"}
    >
      <h2 className="font-semibold">
        {t(`admin.source_match.${what}.title`, { count: found.count })}
      </h2>
      <p className="text-muted-foreground">{t(`admin.source_match.${what}.help`)}</p>
      <ul className="ml-4 list-disc space-y-0.5">
        {found.projects.map((project) => (
          <li key={project.id}>
            <Link
              to={`/projects/${project.id}?tab=settings`}
              className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {project.name}
            </Link>
          </li>
        ))}
      </ul>
      {found.count > found.projects.length ? (
        <p>
          {t("admin.source_match.left_out.more", { count: found.count - found.projects.length })}
        </p>
      ) : null}
    </section>
  );
}
