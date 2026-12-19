// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Which of the six checks each linked project runs, one row per project. */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import { GateStateLabel } from "@/features/projects/devsecops/labels";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";

import { useProjectChecks, type LinkedProject } from "./api";

export function ChecksMatrix({ projects }: { projects: LinkedProject[] }) {
  const { t } = useTranslation("services");
  const { t: tc } = useTranslation("devsecops");
  const results = useProjectChecks(projects);

  return (
    <TableFrame stickyFirstColumn data-testid="service-checks">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th scope="col" className="px-3 py-2 font-semibold">
              {t("field.project")}
            </th>
            {CHECK_TYPES.map((check) => (
              <th key={check} scope="col" className="px-3 py-2 font-semibold">
                {tc(`check.${check}`)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {projects.map((project, index) => {
            const result = results[index];
            return (
              <tr
                key={project.id}
                className="h-10 border-b last:border-b-0"
                data-testid={`service-checks-row-${project.id}`}
              >
                <th scope="row" className="px-3 py-1 text-left font-semibold">
                  <Link
                    to={`/projects/${project.id}?tab=devsecops`}
                    className="text-brand hover:underline"
                  >
                    {project.name}
                  </Link>
                </th>
                {result?.isPending ? (
                  <td colSpan={CHECK_TYPES.length} className="px-3 py-1">
                    <Skeleton className="h-4 w-full" />
                  </td>
                ) : result?.isError ? (
                  <td
                    colSpan={CHECK_TYPES.length}
                    className="px-3 py-1 text-muted-foreground"
                  >
                    {t("checks.load_failed")}
                  </td>
                ) : (
                  CHECK_TYPES.map((check) => {
                    const gate = result?.data?.gates.find((g) => g.check_type === check);
                    return (
                      <td
                        key={check}
                        className="px-3 py-1"
                        data-testid={`service-checks-cell-${project.id}-${check}`}
                        data-state={gate?.state}
                      >
                        {gate ? <GateStateLabel state={gate.state} /> : "-"}
                      </td>
                    );
                  })
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </TableFrame>
  );
}
