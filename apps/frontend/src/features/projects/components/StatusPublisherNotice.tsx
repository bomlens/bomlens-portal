// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Read-only: which connection would post commit statuses for this project,
 * or why none would. Drawn only while the server reports
 * `features.vcs_connections`.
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
import { problemMessage } from "@/lib/problemMessage";

export function StatusPublisherNotice({ projectId }: { projectId: string }) {
  const features = useDeploymentFeatures();
  if (features.vcs_connections !== true) return null;
  return <Publisher projectId={projectId} />;
}

function Publisher({ projectId }: { projectId: string }) {
  const { t } = useTranslation("project_detail");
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
  return (
    <Notice
      tone={publisher.would_post ? "info" : "warning"}
      data-testid="status-publisher"
      data-would-post={publisher.would_post}
      data-source={publisher.source ?? ""}
      data-reason={publisher.reason ?? ""}
    >
      <p className="font-semibold">{t("settings.status_publisher.title")}</p>
      <p>{describe(publisher, t)}</p>
    </Notice>
  );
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
