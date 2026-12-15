// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * No new number cards (design principle 1).
 *
 * A number card is a bordered box whose main content is one number; the
 * structural definition is in `helpers/numberCards.ts`. Counts belong in
 * navigation Counters, the header meta line, box subtitles, counted filter
 * chips and legends, and derived metrics in the metric rows of a summary box.
 *
 * The cards that existed when this guard arrived were listed in
 * `numberCardAllowlist.ts`. A card outside that list fails here with its
 * file and line; an entry whose card is gone fails too, so the list only
 * shrank on purpose, and since DA-2 it must stay empty. The fixtures below pin the definition: one synthetic
 * card that must be caught, and the near misses (a gauge, a headline, page
 * headings, a table cell, a summary box of rows) that must not be.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { checkAllowlist, findNumberCards, type NumberCardHit } from "./helpers/numberCards";
import { NUMBER_CARD_ALLOWLIST } from "./numberCardAllowlist";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..");
const SRC_ROOT = path.join(FRONTEND_ROOT, "src");

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) sourceFiles(full, out);
    else if (entry.name.endsWith(".tsx")) out.push(full);
  }
  return out;
}

function scanSource(): NumberCardHit[] {
  return sourceFiles(SRC_ROOT).flatMap((absolute) => {
    const rel = path.relative(FRONTEND_ROOT, absolute).split(path.sep).join("/");
    return findNumberCards(fs.readFileSync(absolute, "utf8"), rel);
  });
}

const describeHit = (h: NumberCardHit) => `${h.file}:${h.line} ${h.component}`;

describe("number cards in src", () => {
  const hits = scanSource();

  it("adds no number card outside the allowlist", () => {
    const { unexpected } = checkAllowlist(hits, NUMBER_CARD_ALLOWLIST);
    // file:line and the component, so the failure says where the card is.
    expect(unexpected.map(describeHit)).toEqual([]);
  });

  it.each(NUMBER_CARD_ALLOWLIST.map((e) => [`${e.file} ${e.component}`, e] as const))(
    "still finds the allowlisted card %s (remove the entry with the card)",
    (_name, entry) => {
      const { stale } = checkAllowlist(hits, [entry]);
      expect(stale).toEqual([]);
    },
  );

  it("keeps the allowlist empty: every number card is gone (DA-2 end condition)", () => {
    // The list only shrank, and DA-2 emptied it. A new card is not let in
    // by listing it; it is replaced with a count row, a Counter, a meta line
    // entry, a counted chip or a legend.
    expect(NUMBER_CARD_ALLOWLIST).toEqual([]);
    expect(hits.map(describeHit)).toEqual([]);
  });

  it("gives every allowlist entry a one-line reason", () => {
    for (const entry of NUMBER_CARD_ALLOWLIST) {
      expect(entry.reason.trim()).not.toBe("");
      expect(entry.reason).not.toMatch(/\n/);
    }
  });
});

describe("number card definition", () => {
  const detect = (source: string) => findNumberCards(source, "fixture.tsx");

  it("catches a new card and names its file and line", () => {
    const source = [
      "export function StatBox({ label, value }: { label: string; value: number }) {",
      "  return (",
      '    <div className="rounded-md border p-3">',
      '      <span className="text-xs text-muted-foreground">{label}</span>',
      '      <span className="text-2xl font-semibold tabular-nums">{value}</span>',
      "    </div>",
      "  );",
      "}",
    ].join("\n");
    const { unexpected } = checkAllowlist(detect(source), NUMBER_CARD_ALLOWLIST);
    expect(unexpected.map(describeHit)).toEqual(["fixture.tsx:3 StatBox"]);
  });

  it("catches a small value with no tabular-nums when it is the box's emphasised content", () => {
    // The admin health tiles: text-sm semibold `{value}` under a muted label.
    const source = `
      function Tile({ label, value }: { label: string; value: string }) {
        return (
          <div className="rounded-md border bg-background p-3">
            <p className="text-xs text-muted-foreground">{label}</p>
            <p className="mt-1 truncate text-sm font-semibold">{value}</p>
          </div>
        );
      }`;
    expect(detect(source).map((h) => h.component)).toEqual(["Tile"]);
  });

  it("catches a Card whose content is a same-file number component", () => {
    const source = `
      function Delta({ n }: { n: number }) {
        return <div className="font-mono tabular-nums">{n}</div>;
      }
      function Strip() {
        return (
          <Card>
            <CardHeader><CardTitle className="text-xs text-muted-foreground">{t("risk")}</CardTitle></CardHeader>
            <CardContent><Delta n={3} /></CardContent>
          </Card>
        );
      }`;
    expect(detect(source).map((h) => h.component)).toEqual(["Strip"]);
  });

  it("catches a box assembled from a fragment variable and a className variable", () => {
    const source = `
      function Tile({ label, children }: { label: string; children: React.ReactNode }) {
        const body = (
          <>
            <span className="text-xs text-muted-foreground">{label}</span>
            <span className="text-sm font-semibold tabular-nums">{children}</span>
          </>
        );
        const className = cn("flex gap-2 rounded-md border px-3 py-1.5");
        return <div className={className}>{body}</div>;
      }`;
    expect(detect(source).map((h) => h.component)).toEqual(["Tile"]);
  });

  it("ignores a gauge: a large number with no bordered box around it", () => {
    const source = `
      function Gauge({ score }: { score: number }) {
        return (
          <div className="flex flex-col items-center">
            <svg viewBox="0 0 100 50"><path d="M0 50 A50 50 0 0 1 100 50" /></svg>
            <span className="text-3xl font-semibold tabular-nums">{score}</span>
            <span className="text-xs font-semibold text-muted-foreground">{t("risk.label")}</span>
          </div>
        );
      }
      function Overview({ score }: { score: number }) {
        return (
          <Card>
            <CardHeader><CardTitle>{t("overview.risk")}</CardTitle></CardHeader>
            <CardContent>
              <div className="flex flex-col items-center">
                <span className="text-3xl font-semibold tabular-nums">{score}</span>
              </div>
            </CardContent>
          </Card>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a translated headline, even in a bordered box", () => {
    const source = `
      function AuthAside() {
        return (
          <div className="rounded-md border p-10">
            <p className="max-w-md text-2xl font-semibold leading-snug tracking-tight">
              {t("auth.headline")}
            </p>
            <p className="text-xs text-muted-foreground">{t("auth.footer")}</p>
          </div>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores page and section headings", () => {
    const source = `
      function Header({ title, total }: { title: string; total: number }) {
        return (
          <header className="rounded-md border p-4">
            <h1 className="text-2xl font-semibold">{title}</h1>
            <span className="text-sm font-semibold tabular-nums">{total}</span>
          </header>
        );
      }
      function Section({ count }: { count: number }) {
        return (
          <div className="rounded-md border p-4">
            <SectionTitle>{count}</SectionTitle>
          </div>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a count in a table cell inside a bordered table wrapper", () => {
    const source = `
      function Rows({ rows }: { rows: { id: string; count: number }[] }) {
        return (
          <div className="rounded-md border">
            <table>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td className="text-right font-semibold tabular-nums">{row.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a count in a cell of a bordered row, where no table sits inside the box", () => {
    // The row component draws the border itself, so the `table` inside the
    // box does not exclude it; only the cell between box and number does.
    const source = `
      function Row({ count }: { count: number }) {
        return (
          <tr className="rounded-md border">
            <td className="text-right font-semibold tabular-nums">{count}</td>
          </tr>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a panel that holds a list next to its total", () => {
    const source = `
      function Panel({ total, items }: { total: number; items: string[] }) {
        return (
          <div className="rounded-md border p-4">
            <span className="font-semibold tabular-nums">{total}</span>
            <ul>{items.map((item) => <li key={item}>{item}</li>)}</ul>
          </div>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a fact sheet: a box around a definition list", () => {
    const source = `
      function Facts({ version, count }: { version: string; count: number }) {
        return (
          <Card className="p-6">
            <dl className="grid gap-4 sm:grid-cols-2">
              <div><dt className="text-xs text-muted-foreground">{t("version")}</dt><dd className="text-sm font-semibold">{version}</dd></div>
              <div><dt className="text-xs text-muted-foreground">{t("count")}</dt><dd className="text-sm font-semibold tabular-nums">{count}</dd></div>
            </dl>
          </Card>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a summary box whose counts are rows of a list", () => {
    const source = `
      function SummaryBox({ rows }: { rows: { key: string; count: number }[] }) {
        return (
          <section className="rounded-md border">
            <div className="bg-muted px-3 py-2 text-sm font-semibold">{t("summary.title")}</div>
            <ul>
              {rows.map((row) => (
                <li key={row.key} className="flex justify-between px-3 py-2">
                  <span>{t(row.key)}</span>
                  <span className="font-semibold tabular-nums">{row.count}</span>
                </li>
              ))}
            </ul>
          </section>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("ignores a metric row of a summary box: a weighted figure with no frame around it", () => {
    // The shape of SummaryMetricRow (components/primer): the row is a list
    // item and a link with no border or radius, the box that holds it is a
    // separate component, and the figure is weighted and tabular.
    const source = `
      function MetricRow({ label, value, delta }: { label: string; value: string; delta: string }) {
        return (
          <li>
            <Link to="/evidence" className="flex w-full items-center gap-3 px-4 py-2 hover:bg-muted">
              <span className="min-w-0 flex-1">
                <span className="block">{label}</span>
                <span className="text-xs text-muted-foreground">{t("source")}</span>
              </span>
              <span className="shrink-0 font-semibold tabular-nums">{value}</span>
              <span className="text-xs"><span className="tabular-nums">{delta}</span></span>
            </Link>
          </li>
        );
      }
      function Box({ children }: { children: React.ReactNode }) {
        return (
          <section className="rounded-md border bg-background">
            <div className="rounded-t-md border-b bg-muted px-4 py-3"><h2>{t("trends")}</h2></div>
            <ul className="divide-y">{children}</ul>
          </section>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });

  it("still catches the same figure once the row is given a card frame", () => {
    // The near miss above, framed: the difference the detector must see.
    const source = `
      function MetricRow({ label, value }: { label: string; value: string }) {
        return (
          <Link to="/evidence" className="flex items-center gap-3 rounded-md border px-4 py-2">
            <span className="text-xs text-muted-foreground">{label}</span>
            <span className="font-semibold tabular-nums">{value}</span>
          </Link>
        );
      }`;
    expect(detect(source).map((h) => h.component)).toEqual(["MetricRow"]);
  });

  it("ignores aligned digits that are not weighted, such as a date range footnote", () => {
    const source = `
      function Cell({ name, count }: { name: string; count: number }) {
        return (
          <a className="flex justify-between rounded-md border px-3 py-2 text-sm">
            <span className="truncate">{name}</span>
            <span className="text-xs tabular-nums">{count}</span>
          </a>
        );
      }`;
    expect(detect(source)).toEqual([]);
  });
});
