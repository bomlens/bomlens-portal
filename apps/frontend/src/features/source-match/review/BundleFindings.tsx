// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What a preview found: for the person who confirms it, and in the change
 * request for the one who approves it.
 */
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { Notice } from "@/components/primer/Notice";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/source-match/sourceMatchLocale";

import type { Bundle, BundleLibrary, EffectEntry } from "./api";
import { decisionText, effectText, recheckText } from "./reviewText";

/** One list with its heading, which has the count of all entries. */
function Listed({
  id,
  title,
  total,
  children,
}: {
  id: string;
  title: string;
  total: number;
  children: ReactNode[];
}) {
  const { t } = useTranslation("source_match");
  return (
    <section className="space-y-1" data-testid={`source-match-${id}`} data-total={total}>
      <h3 className="text-sm font-semibold">{title}</h3>
      {children.length > 0 ? (
        // A list that scrolls has to be reachable without a pointer.
        <TableFrame
          scrollLabel={title}
          maxHeight="15rem"
          stickyHeader={false}
          className="border-0"
        >
          <ul className="list-disc space-y-0.5 pl-5 text-sm">{children}</ul>
        </TableFrame>
      ) : null}
      {children.length < total ? (
        <p className="text-xs text-muted-foreground" data-testid={`source-match-${id}-cut`}>
          {t("identification.shown", { shown: children.length, total })}
        </p>
      ) : null}
    </section>
  );
}

function Library({ library, was }: { library: BundleLibrary; was?: string }) {
  return (
    <li className="break-words" title={library.purl}>
      <span className="font-mono text-xs">
        {[library.name, library.version].filter(Boolean).join(" ")}
      </span>
      {library.licenses.length > 0 ? ` (${library.licenses.join(", ")})` : null}
      {was ? <span className="block text-xs text-muted-foreground">{was}</span> : null}
    </li>
  );
}

/** The problems that go away and the new ones, for the gate and for the approvals. */
export function EffectLists({
  allowed,
  allowedCount,
  unchecked,
  uncheckedCount,
  blocking,
  blockingCount,
}: {
  allowed: EffectEntry[];
  allowedCount: number;
  unchecked: EffectEntry[];
  uncheckedCount: number;
  blocking: EffectEntry[];
  blockingCount: number;
}) {
  const { t } = useTranslation("source_match");
  const lines = (entries: EffectEntry[]) =>
    entries.map((entry, index) => (
      <li key={index} className="break-words">
        {effectText(entry, t)}
      </li>
    ));
  return (
    <>
      {allowedCount === 0 ? (
        <p className="text-sm" data-testid="source-match-allowed-none">
          {t("review.bundle.allowed_none")}
        </p>
      ) : (
        <Listed
          id="allowed"
          title={t("review.bundle.allowed", { count: allowedCount })}
          total={allowedCount}
        >
          {lines(allowed)}
        </Listed>
      )}
      {blockingCount > 0 ? (
        <Listed
          id="newly-blocking"
          title={t("review.bundle.newly_blocking", { count: blockingCount })}
          total={blockingCount}
        >
          {lines(blocking)}
        </Listed>
      ) : null}
      {allowedCount + blockingCount > 0 ? (
        <p className="text-xs text-muted-foreground" data-testid="source-match-effect-help">
          {t("review.bundle.effect_help")}
        </p>
      ) : null}
      {uncheckedCount > 0 ? (
        <>
          <Listed
            id="unchecked"
            title={t("review.bundle.unchecked", { count: uncheckedCount })}
            total={uncheckedCount}
          >
            {unchecked.map((entry, index) => (
              <li key={index} className="break-words">
                {entry.purl}
              </li>
            ))}
          </Listed>
          <p className="text-xs text-muted-foreground" data-testid="source-match-unchecked-help">
            {t("review.bundle.unchecked_help")}
          </p>
        </>
      ) : null}
    </>
  );
}

/** What has happened since the preview, and where else its commit was scanned. */
export function BundleNotes({ bundle }: { bundle: Bundle }) {
  const { t } = useTranslation("source_match");
  return (
    <>
      {bundle.newer_scan ? (
        <Notice tone="warning" data-testid="source-match-newer-scan">
          {t("review.bundle.newer_scan")}
        </Notice>
      ) : null}
      {bundle.newer_decisions ? (
        <Notice tone="warning" data-testid="source-match-newer-decisions">
          {t("review.bundle.newer_decisions")}
        </Notice>
      ) : null}
      {bundle.same_commit_refs.length > 0 ? (
        <p className="break-words text-sm" data-testid="source-match-same-commit">
          {t("review.bundle.same_commit", { refs: bundle.same_commit_refs.join(", ") })}
        </p>
      ) : null}
    </>
  );
}

/** What a reader has to know about a decision before it is confirmed. */
const MARKS = ["already_declared", "unlisted_version", "weaker_choice", "unranked_choice"] as const;

export function BundleFindings({ bundle }: { bundle: Bundle }) {
  const { t } = useTranslation("source_match");
  return (
    <div className="space-y-4">
      {bundle.removed_count === 0 ? (
        <p className="text-sm" data-testid="source-match-removed-none">
          {t("review.bundle.removed_none")}
        </p>
      ) : (
        <Listed
          id="removed"
          title={t("review.bundle.removed", { count: bundle.removed_count })}
          total={bundle.removed_count}
        >
          {bundle.removed.map((library, index) => (
            <Library key={index} library={library} />
          ))}
        </Listed>
      )}
      {bundle.added_count > 0 ? (
        <Listed
          id="added"
          title={t("review.bundle.added", { count: bundle.added_count })}
          total={bundle.added_count}
        >
          {bundle.added.map((library, index) => (
            <Library key={index} library={library} />
          ))}
        </Listed>
      ) : null}
      {bundle.changed_count > 0 ? (
        <Listed
          id="changed"
          title={t("review.bundle.changed", { count: bundle.changed_count })}
          total={bundle.changed_count}
        >
          {bundle.changed.map((library, index) => (
            <Library
              key={index}
              library={library}
              was={t("review.bundle.was", {
                version: library.previous_version ?? t("review.bundle.no_version"),
              })}
            />
          ))}
        </Listed>
      ) : null}
      <EffectLists
        allowed={bundle.allowed}
        allowedCount={bundle.allowed_count}
        unchecked={bundle.unchecked}
        uncheckedCount={bundle.unchecked_count}
        blocking={bundle.newly_blocking}
        blockingCount={bundle.newly_blocking_count}
      />
      {bundle.decisions_count > 0 ? (
        <Listed
          id="decisions"
          title={t("review.bundle.decisions", { count: bundle.decisions_count })}
          total={bundle.decisions_count}
        >
          {bundle.decisions.map((decision) => (
            <li key={decision.sequence} className="break-words" data-testid="source-match-decision">
              <span className="font-mono text-xs">{decision.name}</span>
              {`: ${decisionText(decision, t)}`}
              {decision.recheck_reason ? (
                <span
                  className="block text-xs font-semibold"
                  data-testid="source-match-decision-unused"
                >
                  {`${t("review.bundle.not_used")}: ${recheckText(decision.recheck_reason, t)}`}
                </span>
              ) : null}
              {MARKS.filter((mark) => decision[mark]).map((mark) => (
                <span
                  key={mark}
                  className="block text-xs font-semibold"
                  data-testid="source-match-decision-mark"
                  data-mark={mark}
                >
                  {t(`review.bundle.${mark}`)}
                </span>
              ))}
              {decision.reason ? (
                <span className="block whitespace-pre-line text-xs text-muted-foreground">
                  {decision.reason}
                </span>
              ) : null}
            </li>
          ))}
        </Listed>
      ) : null}
    </div>
  );
}
