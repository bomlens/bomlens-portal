// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Read-only: which connection would post commit statuses for this project,
 * or why none would. Drawn only while the server reports
 * `features.vcs_connections` and `features.gate_verdicts`: without verdicts
 * nothing is posted. A project with no connection or no Git URL is set up as
 * intended until someone adds one, so that is information, not a warning.
 *
 * While pending statuses are on and the project posts verdicts, one more
 * line says whether the pipeline webhook's deliveries arrive (unit 4-14),
 * with the last delivery's time for developers and above. A delivery gap
 * turns the notice into a warning: the code host may have disabled the
 * webhook, and pending statuses have stopped.
 */
import { useQuery } from "@tanstack/react-query";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";

import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import {
  getStatusPublisher,
  statusPublisherKey,
  type StatusPublisher,
} from "@/features/admin/connections/api";
import { formatAbsoluteTime } from "@/lib/absoluteTime";
import { problemMessage } from "@/lib/problemMessage";

export function StatusPublisherNotice({ projectId }: { projectId: string }) {
  const features = useDeploymentFeatures();
  if (features.vcs_connections !== true || features.gate_verdicts !== true) return null;
  return <Publisher projectId={projectId} />;
}

function Publisher({ projectId }: { projectId: string }) {
  const { t, i18n } = useTranslation("project_detail");
  const query = useQuery({
    queryKey: statusPublisherKey(projectId),
    queryFn: () => getStatusPublisher(projectId),
  });

  if (query.isPending) return <Skeleton className="h-16 w-full" />;
  if (query.isError) {
    return (
      <Notice tone="error" data-testid="status-publisher-error">
        {problemMessage(query.error, t, {
          action: "settings.status_publisher.load_failed",
        })}
      </Notice>
    );
  }

  const publisher = query.data;
  const hooks = publisher.hook_deliveries ?? null;
  const hookLine = hooks ? describeHooks(publisher, t, i18n.language) : null;
  return (
    <Notice
      tone={tone(publisher)}
      data-testid="status-publisher"
      data-would-post={publisher.would_post}
      data-source={publisher.source ?? ""}
      data-reason={publisher.reason ?? ""}
      data-hook-deliveries={hooks ?? ""}
    >
      <p className="font-semibold">{t("settings.status_publisher.title")}</p>
      <p>{describe(publisher, t)}</p>
      {hookLine ? <p data-testid="status-publisher-hooks">{hookLine}</p> : null}
    </Notice>
  );
}

function tone(publisher: StatusPublisher): "info" | "warning" {
  if (!publisher.would_post) {
    return publisher.reason === "no_binding" || publisher.reason === "no_git_url"
      ? "info"
      : "warning";
  }
  const hooks = publisher.hook_deliveries ?? null;
  return hooks === null || hooks === "recent" ? "info" : "warning";
}

function describe(publisher: StatusPublisher, t: TFunction<"project_detail">): string {
  if (!publisher.would_post) {
    return t(`settings.status_publisher.reason.${publisher.reason}`);
  }
  // A viewer is told that statuses post, not through what.
  if (!publisher.source) return t("settings.status_publisher.posts");
  const sentence = t(`settings.status_publisher.${publisher.source}`, {
    name: publisher.name,
    repo: publisher.repo_full_name,
    url: publisher.base_url,
  });
  if (!publisher.posting_account) return sentence;
  const account = t("settings.status_publisher.account", {
    account: publisher.posting_account,
  });
  return `${sentence} ${account}`;
}

function describeHooks(
  publisher: StatusPublisher,
  t: TFunction<"project_detail">,
  language: string,
): string {
  const state = publisher.hook_deliveries;
  if (state === "none" || !state) return t("settings.status_publisher.hooks.none");
  // Developers and above get the time; a viewer learns only the state.
  const at = publisher.last_hook_delivery_at;
  if (!at) return t(`settings.status_publisher.hooks.${state}`);
  return t(`settings.status_publisher.hooks.${state}_at`, {
    when: formatAbsoluteTime(at, language),
  });
}
