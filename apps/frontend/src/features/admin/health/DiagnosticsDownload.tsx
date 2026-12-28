// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The button and the dialog for the diagnostics file.
 *
 * The file is meant to be handed on, so what is in it and what is not is said
 * before it is made. It is requested once per press: no retry, no refetch and
 * nothing waiting for the network to come back, because every request leaves
 * an audit row and reads the whole installation.
 *
 * When the server cannot make it, the same file can be made on the server, so
 * that command is shown instead of "try again".
 */
import { DownloadIcon } from "@primer/octicons-react";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Spinner } from "@/components/primer/Spinner";
import { CopyButton } from "@/components/primer/copy-button";
import {
  DIAGNOSTICS_COMMAND,
  type DiagnosticsSection,
  downloadDiagnostics,
} from "@/features/admin/health/api/adminDiagnosticsApi";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { docsPageUrl } from "@/lib/docsUrl";
import { ProblemError } from "@/lib/problem";

const INCLUDED = ["versions", "state", "tasks", "scans", "settings", "scale"] as const;
const EXCLUDED = ["secrets", "names", "text", "logs"] as const;

/** The command for Helm, and for a container that does not stay up. */
const COMMAND_GUIDE_PATH = "docs/admin-guide/disk-and-health#diagnostics-command";

/** On a small screen the result would appear below what is visible. */
function showResult(result: HTMLElement | null) {
  result?.scrollIntoView?.({ block: "nearest" });
}

/** No answer, or an answer that the server could not make the file. */
function isServerFailure(error: unknown): boolean {
  return !(error instanceof ProblemError) || error.status === 0 || error.status >= 500;
}

function Failure({ error }: { error: unknown }) {
  const { t } = useTranslation("admin");
  if (isServerFailure(error)) {
    return (
      <Notice tone="error" data-testid="admin-diagnostics-error" data-reason="server">
        <p>{t("admin.health.diagnostics.failed")}</p>
        <div className="mt-2 flex items-start gap-1">
          <code
            className="min-w-0 flex-1 break-all rounded-sm bg-muted px-2 py-1 font-mono text-xs"
            data-testid="admin-diagnostics-command"
          >
            {DIAGNOSTICS_COMMAND}
          </code>
          <CopyButton
            value={DIAGNOSTICS_COMMAND}
            label={t("admin.health.diagnostics.command")}
          />
        </div>
        <p className="mt-2">
          {t("admin.health.diagnostics.other_installs")}{" "}
          <a
            href={docsPageUrl(COMMAND_GUIDE_PATH)}
            target="_blank"
            rel="noopener noreferrer"
            className="font-semibold underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
            data-testid="admin-diagnostics-guide"
          >
            {t("admin.health.diagnostics.guide")}
          </a>
        </p>
      </Notice>
    );
  }
  const busy = error instanceof ProblemError && error.status === 429;
  return (
    <Notice
      tone="error"
      data-testid="admin-diagnostics-error"
      data-reason={busy ? "busy" : "refused"}
    >
      {busy
        ? t("admin.health.diagnostics.busy", { seconds: error.retryAfterSeconds ?? 20 })
        : t(adminErrorMessageKey(error))}
    </Notice>
  );
}

function Done({ missing }: { missing: DiagnosticsSection[] }) {
  const { t } = useTranslation("admin");
  if (missing.length === 0) {
    return (
      <Notice tone="success" data-testid="admin-diagnostics-done">
        {t("admin.health.diagnostics.done")}
      </Notice>
    );
  }
  return (
    <Notice tone="warning" data-testid="admin-diagnostics-incomplete">
      <p>{t("admin.health.diagnostics.incomplete")}</p>
      <ul className="mt-1 list-disc pl-5">
        {missing.map((section) => (
          <li key={section} data-section={section}>
            {t(`admin.health.diagnostics.section.${section}`)}
          </li>
        ))}
      </ul>
    </Notice>
  );
}

export function DiagnosticsDownload() {
  const { t } = useTranslation("admin");
  const [open, setOpen] = useState(false);
  const request = useRef<AbortController | null>(null);
  const download = useMutation({
    mutationFn: () => {
      request.current = new AbortController();
      return downloadDiagnostics(request.current.signal);
    },
    retry: false,
    // The default holds a request made offline and sends it later by itself.
    networkMode: "always",
    // The dialog says what went wrong.
    meta: { errorToast: false },
  });

  // Leaving the page or the dialog gives up on the file.
  useEffect(() => () => request.current?.abort(), []);

  function changeOpen(next: boolean) {
    if (!next) {
      request.current?.abort();
      download.reset();
    }
    setOpen(next);
  }

  return (
    <>
      <Button
        size="sm"
        variant="outline"
        onClick={() => changeOpen(true)}
        data-testid="admin-diagnostics-open"
      >
        <DownloadIcon size={16} />
        {t("admin.health.diagnostics.open")}
      </Button>
      <PrimerDialog
        open={open}
        onOpenChange={changeOpen}
        title={t("admin.health.diagnostics.title")}
        description={t("admin.health.diagnostics.description")}
        width="large"
        testId="admin-diagnostics-dialog"
        footer={
          <>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => changeOpen(false)}
              data-testid="admin-diagnostics-close"
            >
              {t("admin.health.diagnostics.close")}
            </Button>
            <Button
              size="sm"
              onClick={() => download.mutate()}
              disabled={download.isPending}
              data-testid="admin-diagnostics-submit"
            >
              {download.isPending ? <Spinner size="small" /> : null}
              {download.isPending
                ? t("admin.health.diagnostics.making")
                : t("admin.health.diagnostics.submit")}
            </Button>
          </>
        }
      >
        <div className="space-y-4 text-sm">
          <section>
            <h3 className="font-semibold">{t("admin.health.diagnostics.included_title")}</h3>
            <ul className="mt-1 list-disc space-y-1 pl-5" data-testid="admin-diagnostics-included">
              {INCLUDED.map((part) => (
                <li key={part}>{t(`admin.health.diagnostics.included.${part}`)}</li>
              ))}
            </ul>
          </section>
          <section>
            <h3 className="font-semibold">{t("admin.health.diagnostics.excluded_title")}</h3>
            <ul className="mt-1 list-disc space-y-1 pl-5" data-testid="admin-diagnostics-excluded">
              {EXCLUDED.map((part) => (
                <li key={part}>{t(`admin.health.diagnostics.excluded.${part}`)}</li>
              ))}
            </ul>
          </section>
          <p className="text-muted-foreground">{t("admin.health.diagnostics.check")}</p>
          {download.isError || download.isSuccess ? (
            <div ref={showResult}>
              {download.isError ? <Failure error={download.error} /> : null}
              {download.isSuccess ? <Done missing={download.data} /> : null}
            </div>
          ) : null}
        </div>
      </PrimerDialog>
    </>
  );
}
