// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Number cards that existed when the detector was introduced (design
 * principle 1). This list only shrinks: `numberCards.test.ts` fails on a card
 * that is not listed here and on an entry whose card is gone, so removing a
 * card and removing its entry happen in the same change. The design alignment
 * step named in each reason replaces the card; the list is empty at the end of
 * that step.
 */
import type { AllowlistEntry } from "./helpers/numberCards";

export const NUMBER_CARD_ALLOWLIST: AllowlistEntry[] = [
  {
    file: "src/features/dashboard/ActionQueuePanel.tsx",
    component: "QueueTile",
    reason: "Dashboard to-do tiles; become count rows that open the filtered list (DA-2.1, needs DA-B filters).",
  },
  {
    file: "src/features/dashboard/TrendsPanel.tsx",
    component: "LevelTile",
    reason: "Open-finding trend tiles; become metric rows in the trends summary box (DA-2.1).",
  },
  {
    file: "src/features/dashboard/TrendsPanel.tsx",
    component: "FlowTile",
    reason: "New against resolved tile; becomes a metric row in the trends summary box (DA-2.1).",
  },
  {
    file: "src/features/dashboard/DashboardPage.tsx",
    component: "KpiCard",
    reason: "Dashboard KPI cards; removed, the to-do rows and the recent scans table carry the same numbers (DA-2.1).",
  },
  {
    file: "src/features/projects/components/GovernanceBand.tsx",
    component: "Tile",
    reason: "Band above every project tab; moves to Overview, the header meta line keeps gate, score and approvals (DA-2.2).",
  },
  {
    file: "src/features/projects/components/GovernanceBand.tsx",
    component: "GovernanceBand",
    reason: "Critical trend box in the same band; becomes a metric row on Overview (DA-2.2).",
  },
  {
    file: "src/features/projects/components/GateResultCard.tsx",
    component: "GateMetric",
    reason: "Gate result counts on Overview; become a summary sentence with Counters (DA-2.5).",
  },
  {
    file: "src/features/devsecops/PortfolioPanels.tsx",
    component: "Card",
    reason: "DevSecOps portfolio summary cards; become counted filter chips and box subtitles (DA-2.3).",
  },
  {
    file: "src/features/devsecops/EvidencePage.tsx",
    component: "EvidencePage",
    reason: "Inline evidence state totals; become counted filter chips over the evidence table (DA-2.3).",
  },
  {
    file: "src/features/groups/GroupDetailPage.tsx",
    component: "StatTile",
    reason: "Group detail stat tiles; become a summary sentence with Counters (DA-2.5).",
  },
  {
    file: "src/features/projects/ComparePage.tsx",
    component: "SummaryStrip",
    reason: "Compare summary cards; become a summary box with delta rows (DA-2.5).",
  },
  {
    file: "src/features/admin/health/TrivyDBPanel.tsx",
    component: "KpiTile",
    reason: "System health feed tiles; become rows of the feed list summary box (DA-2.4).",
  },
  {
    file: "src/features/admin/health/KevFeedPanel.tsx",
    component: "KpiTile",
    reason: "System health feed tiles; become rows of the feed list summary box (DA-2.4).",
  },
  {
    file: "src/features/admin/health/EolPanel.tsx",
    component: "KpiTile",
    reason: "System health feed tiles; become rows of the feed list summary box (DA-2.4).",
  },
  {
    file: "src/features/admin/health/MaliciousPanel.tsx",
    component: "Kpi",
    reason: "System health feed tiles; become rows of the feed list summary box (DA-2.4).",
  },
  {
    file: "src/features/projects/components/VexImportDialog.tsx",
    component: "SummaryStat",
    reason: "VEX import result counts; become a summary sentence with Counters (DA-2.5).",
  },
];
