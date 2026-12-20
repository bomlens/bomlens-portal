// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Stored verdicts, one row each; the commit links to the verdict page. */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { TableFrame } from "@/components/primer/TableFrame";

import { ExceptedMark } from "./ExceptedMark";
import { shortSha } from "./shortSha";
import { OverallLabel } from "./verdictLabels";
import type { VerdictSummary } from "./verdictsApi";

export function VerdictTable({
  items,
  currentId,
  testId,
}: {
  items: VerdictSummary[];
  /** The verdict being read, when this is its commit's history. */
  currentId?: string;
  testId: string;
}) {
  const { t } = useTranslation("devsecops");
  return (
    <TableFrame data-testid={testId}>
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.commit")}</th>
            <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.result")}</th>
            <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.failed")}</th>
            <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.status")}</th>
            <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.when")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr
              key={item.id}
              className="h-10 border-b last:border-b-0"
              data-testid="verdict-row"
              data-verdict-id={item.id}
              data-overall={item.overall}
              data-head={item.is_head}
              aria-current={item.id === currentId ? "true" : undefined}
            >
              <td className="px-3 py-1">
                <Link
                  className="font-mono underline underline-offset-2"
                  to={`/projects/${item.project_id}/gate-verdicts/${item.id}`}
                  data-testid="verdict-link"
                >
                  {shortSha(item.commit_sha)}
                </Link>
                <span className="ml-2 text-xs text-muted-foreground">
                  {item.id === currentId
                    ? t("verdicts.current")
                    : item.is_head
                      ? null
                      : t("verdicts.superseded")}
                </span>
              </td>
              <td className="px-3 py-1">
                <OverallLabel value={item.overall} />
              </td>
              <td className="px-3 py-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    {item.failed_checks.length > 0
                      ? item.failed_checks.map((c) => t(`check.${c}`)).join(", ")
                      : "-"}
                  </span>
                  <ExceptedMark count={item.excepted_count} />
                </div>
              </td>
              <td className="px-3 py-1">{t(`verdicts.delivery.${item.delivery_state}`)}</td>
              <td className="px-3 py-1">
                <RelativeTime value={item.created_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableFrame>
  );
}
