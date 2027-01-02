// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * One match: what it may be of, its files by name, and the decision. A
 * suggestion of the default branch and a decision that is not used any more are
 * shown apart from the decision in force and only fill in the form. What is saved
 * is always about the match as it is on screen: after somebody else was faster it
 * is read again, shown, and saved only when the reader says so once more.
 */
import { Radio } from "@primer/react";
import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import "@/features/source-match/sourceMatchLocale";
import { problemMessage } from "@/lib/problemMessage";

import {
  DECISIONS,
  readItem,
  saveDecision,
  useKeepEtag,
  useRefreshReview,
  useReviewFiles,
  type Decision,
  type ReviewItem,
  type ReviewPage,
} from "./api";
import { DecisionInForce } from "./DecisionInForce";
import { decisionText, inForce, ITEM_TONE, recheckText, refusalOf, reviewErrorMessage } from "./reviewText";

const REASON_MAX = 2000;
const NAME_MAX = 500;
const VERSION_MAX = 200;
/** What a decision names, and the ones that need a reason. */
const NAMES: Partial<Record<Decision, "name" | "version" | "library">> = {
  declared: "name",
  version: "version",
  origin: "library",
};
const NEEDS_REASON: readonly Decision[] = ["ours", "coincidence", "add", "origin"];

interface Seen {
  item: ReviewItem;
  /** The version the match was read at. */
  etag: string;
}

export function ItemDrawer({
  projectId,
  review,
  opened,
  onClose,
}: {
  projectId: string;
  review: ReviewPage;
  opened: Seen;
  onClose: () => void;
}) {
  const { t } = useTranslation("source_match");
  const [seen, setSeen] = useState(opened);
  const { item } = seen;
  const fact = "text-muted-foreground";
  const versions = Object.entries(item.versions);
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={item.name}
      titleTestId="source-match-item-title"
      position="right"
      width="large"
      testId="source-match-item"
      headerExtra={
        <StatusPill tone={ITEM_TONE[item.state]}>{t(`review.state.${item.state}`)}</StatusPill>
      }
    >
      <div className="space-y-4">
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className={fact}>{t("review.drawer.kind")}</dt>
          <dd>{t(`review.kind.${item.kind}`)}</dd>
          {item.reasons.length > 0 ? (
            <>
              <dt className={fact}>{t("review.drawer.why")}</dt>
              <dd>
                {item.reasons
                  .map((reason) => t(`review.why.${reason}`, { defaultValue: reason }))
                  .join(", ")}
              </dd>
            </>
          ) : null}
          {item.licenses.length > 0 ? (
            <>
              <dt className={fact}>{t("review.column.licenses")}</dt>
              <dd className="break-words">{item.licenses.join(", ")}</dd>
            </>
          ) : null}
          {versions.length > 0 ? (
            <>
              <dt className={fact}>{t("review.drawer.versions")}</dt>
              <dd className="break-words">
                {versions
                  .map(([version, count]) => t("review.drawer.version", { version, count }))
                  .join(", ")}
              </dd>
            </>
          ) : null}
          {item.candidates.length > 0 ? (
            <>
              <dt className={fact}>{t("review.drawer.candidates")}</dt>
              <dd>
                <ul className="space-y-0.5">
                  {item.candidates.map((candidate, index) => (
                    <li key={index} className="break-words" title={candidate.purls.join("\n")}>
                      <span className="font-mono text-xs">
                        {[candidate.name, candidate.versions.join(", ")].filter(Boolean).join(" ")}
                      </span>
                      {candidate.licenses.length > 0
                        ? ` (${candidate.licenses.join(", ")})`
                        : null}
                      {candidate.weaker ? (
                        <span
                          className="block text-xs text-muted-foreground"
                          data-testid="source-match-weaker"
                        >
                          {t("review.drawer.weaker")}
                        </span>
                      ) : null}
                      {candidate.unranked ? (
                        <span
                          className="block text-xs text-muted-foreground"
                          data-testid="source-match-unranked"
                        >
                          {t("review.drawer.unranked")}
                        </span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </dd>
            </>
          ) : null}
          {inForce(item) ? (
            <>
              <dt className={fact}>{t("review.column.decision")}</dt>
              <dd className="break-words" data-testid="source-match-item-decision">
                <DecisionInForce item={item} origin={review.origin} reasons />
              </dd>
            </>
          ) : null}
        </dl>

        {item.blocked ? (
          <Notice tone="warning" data-testid="source-match-item-blocked">
            {t(`review.blocked.${item.blocked}`, {
              defaultValue: t("review.blocked.no_key"),
            })}{" "}
            {t("review.blocked_next")}
          </Notice>
        ) : !review.is_latest ? (
          <Notice data-testid="source-match-item-old">{t("review.not_latest")}</Notice>
        ) : (
          <DecisionForm
            projectId={projectId}
            reviewId={review.review_id}
            seen={seen}
            onRead={setSeen}
            onSaved={onClose}
          />
        )}
        <Files projectId={projectId} item={item} />
      </div>
    </PrimerDialog>
  );
}

function Reason({ text }: { text: string | null }) {
  return text ? (
    <span className="block whitespace-pre-line text-xs text-muted-foreground">{text}</span>
  ) : null;
}

interface Draft {
  decision: Decision | null;
  reason: string;
  name: string;
  version: string;
  /** The `library` of a candidate. */
  library: string;
}

/** The field of the form that the server names in a refusal. */
const REFUSED: Record<string, keyof Draft> = {
  reason: "reason",
  declared_as: "name",
  version: "version",
  choice: "library",
};

/** As the server reads it: a version the engine writes where it found none is no version. */
const isVersion = (text: string) => !/\s/.test(text) && text.toLowerCase() !== "unknown";

const EMPTY: Draft = { decision: null, reason: "", name: "", version: "", library: "" };

function DecisionForm({
  projectId,
  reviewId,
  seen,
  onRead,
  onSaved,
}: {
  projectId: string;
  reviewId: string;
  seen: Seen;
  onRead: (seen: Seen) => void;
  onSaved: () => void;
}) {
  const { item, etag } = seen;
  const { t } = useTranslation("source_match");
  const { toast } = useToast();
  const refresh = useRefreshReview(projectId);
  const keepEtag = useKeepEtag(projectId);
  const id = useId();
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refused, setRefused] = useState<keyof Draft | null>(null);
  // Somebody was faster. Until the match is read again nothing can be saved.
  const [conflict, setConflict] = useState<"unread" | "changed" | "same" | null>(null);

  const choices = DECISIONS.filter(
    (decision) =>
      // A file that several libraries claim is no package of its own, and only it
      // came from one of them.
      (decision === "origin"
        ? item.kind === "contest"
        : !["add", "version", "declared"].includes(decision) || item.kind === "group") &&
      (decision !== "later" || item.decision !== null),
  );
  const { decision } = draft;
  const names = decision === null ? undefined : NAMES[decision];
  // What keeps the button off, said next to it. The decision to take back may have
  // been taken back, and a library may not be a candidate any more.
  const missing =
    decision === null || !choices.includes(decision)
      ? "need_choice"
      : names !== undefined &&
          (names === "library"
            ? !item.candidates.some((candidate) => candidate.library === draft.library)
            : draft[names].trim() === "")
        ? `need_${names}`
        : NEEDS_REASON.includes(decision) && draft.reason.trim() === ""
          ? "need_reason"
          : null;
  const version = draft.version.trim();
  const badVersion = decision === "version" && version !== "" && !isVersion(version);
  const ready = conflict !== "unread" && missing === null && !badVersion;
  const said = conflict === "unread" ? null : missing;

  /** What a field needs beside its help where it is the one that is wrong. */
  function wrong(field: keyof Draft, help?: string) {
    const at =
      field === "version" && badVersion
        ? `${id}-version-wrong`
        : refused === field
          ? `${id}-error`
          : null;
    return {
      "aria-invalid": at !== null || undefined,
      "aria-describedby": [at, help].filter(Boolean).join(" ") || undefined,
    };
  }

  function change(values: Partial<Draft>) {
    setDraft({ ...draft, ...values });
    if (refused !== null && (refused in values || "decision" in values)) {
      setRefused(null);
      setError(null);
    }
  }
  const earlier = item.state === "recheck" ? item.decision : null;

  function fill(from: NonNullable<ReviewItem["proposal"]>) {
    const known = choices.find((choice) => choice === from.decision);
    if (!known) return;
    const chosen = item.candidates.find(
      ({ purls, library }) =>
        from.choice !== null && (purls.length > 0 ? purls : [library]).includes(from.choice),
    );
    setDraft({
      decision: known,
      reason: from.reason ?? "",
      name: from.declared_as ?? "",
      version: from.version ?? "",
      library: chosen?.library ?? "",
    });
  }

  async function readAgain() {
    setPending(true);
    setConflict("unread");
    setError(null);
    try {
      const now = await readItem(projectId, item.id);
      if (now) {
        onRead(now);
        setConflict(sameDecision(item, now.item) ? "same" : "changed");
      } else {
        setError(t("review.conflict.unread"));
      }
    } catch (err) {
      setError(refusalOf(err) ? reviewErrorMessage(err, t) : t("review.conflict.unread"));
    }
    setPending(false);
  }

  async function save() {
    if (decision === null) return;
    setPending(true);
    setError(null);
    setRefused(null);
    setConflict(null);
    try {
      const saved = await saveDecision(projectId, reviewId, etag, {
        item_number: item.item_number,
        decision,
        ...(decision !== "later" && draft.reason.trim() ? { reason: draft.reason.trim() } : {}),
        ...(decision === "declared" ? { declared_as: draft.name.trim() } : {}),
        ...(decision === "version" ? { version: draft.version.trim() } : {}),
        ...(decision === "origin" ? { choice: draft.library } : {}),
      });
      keepEtag(reviewId, etag, saved.etag);
      toast(t("review.form.saved"), { tone: "success", key: "source-match-decision" });
      onSaved();
    } catch (err) {
      if (refusalOf(err) === "stale") {
        await readAgain();
      } else {
        setError(reviewErrorMessage(err, t));
        setRefused(REFUSED[refusalOf(err) ?? ""] ?? null);
        setPending(false);
      }
    }
    // After a refusal too: somebody else may have decided, or the branch moved on.
    refresh();
  }

  return (
    <form
      className="space-y-3 border-t pt-4 text-sm"
      data-testid="source-match-decision-form"
      onSubmit={(event) => {
        event.preventDefault();
        if (ready && !pending) void save();
      }}
    >
      {earlier ? (
        <Notice tone="warning" data-testid="source-match-earlier">
          <p>
            {t("review.recheck.title")}{" "}
            {item.recheck_reason ? recheckText(item.recheck_reason, t) : null}
          </p>
          <p className="break-words">
            {`${t("review.earlier.said")}: ${decisionText(earlier, t)}`}
            <Reason text={earlier.reason} />
          </p>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => fill(earlier)}
            data-testid="source-match-earlier-use"
          >
            {t("review.earlier.use")}
          </Button>
        </Notice>
      ) : null}
      {item.proposed && item.state !== "decided" ? (
        <Notice data-testid="source-match-proposal">
          <p>{t("review.proposal.title")}</p>
          {item.proposal ? (
            <>
              <p className="break-words">
                {decisionText(item.proposal, t)}
                <Reason text={item.proposal.reason} />
              </p>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => item.proposal && fill(item.proposal)}
                data-testid="source-match-proposal-use"
              >
                {t("review.proposal.use")}
              </Button>
            </>
          ) : (
            <p>{t("review.proposal.gone")}</p>
          )}
        </Notice>
      ) : null}

      <fieldset className="space-y-2">
        <legend className="text-sm font-semibold">{t("review.form.legend")}</legend>
        {choices.map((choice) => (
          <div key={choice} className="flex items-start gap-2">
            <Radio
              id={`${id}-${choice}`}
              name={`${id}-decision`}
              value={choice}
              checked={decision === choice}
              onChange={() => change({ decision: choice })}
              aria-describedby={`${id}-${choice}-help`}
              data-testid={`source-match-decide-${choice}`}
            />
            <div>
              <Label htmlFor={`${id}-${choice}`} className="font-normal">
                {t(`review.decision.${choice}`)}
              </Label>
              <p id={`${id}-${choice}-help`} className="text-xs text-muted-foreground">
                {t(`review.form.${choice}_help`)}
              </p>
            </div>
          </div>
        ))}
      </fieldset>

      {decision === "declared" ? (
        <Field id={`${id}-name`} label={t("review.form.name")} help={t("review.form.name_help")}>
          <Input
            id={`${id}-name`}
            value={draft.name}
            required
            maxLength={NAME_MAX}
            {...wrong("name", `${id}-name-help`)}
            onChange={(event) => change({ name: event.target.value })}
            data-testid="source-match-decide-name"
          />
        </Field>
      ) : null}
      {decision === "version" ? (
        <Field
          id={`${id}-version-value`}
          label={t("review.form.version")}
          help={t("review.form.version_field_help")}
        >
          <Input
            id={`${id}-version-value`}
            value={draft.version}
            required
            maxLength={VERSION_MAX}
            {...wrong("version", `${id}-version-value-help`)}
            onChange={(event) => change({ version: event.target.value })}
            data-testid="source-match-decide-version-value"
          />
          {badVersion ? (
            <p
              id={`${id}-version-wrong`}
              role="alert"
              className="text-xs text-status-danger-foreground"
              data-testid="source-match-decide-version-wrong"
            >
              {t("review.errors.version")}
            </p>
          ) : null}
        </Field>
      ) : null}
      {decision === "origin" ? (
        <fieldset
          role="radiogroup"
          aria-required="true"
          {...wrong("library")}
          className="space-y-2"
          data-testid="source-match-decide-libraries"
        >
          <legend className="text-sm font-semibold">{t("review.form.library")}</legend>
          {item.candidates.map((candidate, index) => (
            <div key={candidate.library} className="flex items-start gap-2">
              <Radio
                id={`${id}-library-${index}`}
                name={`${id}-library`}
                value={candidate.library}
                checked={draft.library === candidate.library}
                required
                onChange={() => change({ library: candidate.library })}
                aria-describedby={
                  candidate.weaker || candidate.unranked
                    ? `${id}-library-${index}-terms`
                    : undefined
                }
                data-testid="source-match-decide-library"
              />
              <div>
                <Label htmlFor={`${id}-library-${index}`} className="break-all font-normal">
                  {candidate.purls[0] ?? candidate.name}
                  {candidate.licenses.length > 0 ? ` (${candidate.licenses.join(", ")})` : null}
                </Label>
                {candidate.weaker || candidate.unranked ? (
                  <p
                    id={`${id}-library-${index}-terms`}
                    className="text-xs text-muted-foreground"
                  >
                    {[
                      candidate.weaker && t("review.drawer.weaker"),
                      candidate.unranked && t("review.drawer.unranked"),
                    ]
                      .filter(Boolean)
                      .join(" ")}
                  </p>
                ) : null}
              </div>
            </div>
          ))}
        </fieldset>
      ) : null}
      {decision !== null && decision !== "later" ? (
        <Field
          id={`${id}-reason`}
          label={t("review.form.reason")}
          help={t("review.form.reason_help")}
        >
          <Textarea
            id={`${id}-reason`}
            rows={3}
            block
            value={draft.reason}
            required={NEEDS_REASON.includes(decision)}
            maxLength={REASON_MAX}
            {...wrong("reason", `${id}-reason-help`)}
            onChange={(event) => change({ reason: event.target.value })}
            data-testid="source-match-decide-reason"
          />
        </Field>
      ) : null}
      {error ? (
        <Notice tone="error" id={`${id}-error`} data-testid="source-match-decide-error">
          {error}
          {conflict === "unread" ? (
            <span className="mt-2 block">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={pending}
                onClick={() => void readAgain()}
                data-testid="source-match-read-again"
              >
                {t("review.read_again")}
              </Button>
            </span>
          ) : null}
        </Notice>
      ) : null}
      {conflict === "changed" || conflict === "same" ? (
        <Notice
          tone="warning"
          data-testid="source-match-conflict"
          data-conflict={conflict}
        >
          <p>{t(`review.conflict.${conflict}`)}</p>
          {conflict === "changed" ? (
            <p className="break-words">
              {item.decision?.on_this_scan
                ? `${t("review.conflict.now")}: ${decisionText(item.decision, t)}`
                : t("review.conflict.none")}
              <Reason text={(item.decision?.on_this_scan && item.decision.reason) || null} />
            </p>
          ) : null}
        </Notice>
      ) : null}
      <Button
        type="submit"
        disabled={!ready || pending}
        aria-describedby={said ? `${id}-missing` : undefined}
        data-testid="source-match-decide-save"
      >
        {t(
          conflict === "changed" && item.decision?.on_this_scan
            ? "review.conflict.replace"
            : "review.form.save",
        )}
      </Button>
      {said ? (
        <p
          id={`${id}-missing`}
          className="text-xs text-muted-foreground"
          data-testid="source-match-decide-missing"
        >
          {t(`review.form.${said}`)}
        </p>
      ) : null}
      <p className="text-xs text-muted-foreground" data-testid="source-match-exception-note">
        {t("review.form.exception")}
      </p>
    </form>
  );
}

function sameDecision(before: ReviewItem, now: ReviewItem): boolean {
  return before.state === now.state && before.decision?.sequence === now.decision?.sequence;
}

function Field({
  id,
  label,
  help,
  children,
}: {
  id: string;
  label: string;
  help: string;
  children: ReactNode;
}) {
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      {children}
      <p id={`${id}-help`} className="text-xs text-muted-foreground">
        {help}
      </p>
    </div>
  );
}

function Files({ projectId, item }: { projectId: string; item: ReviewItem }) {
  const { t } = useTranslation("source_match");
  const query = useReviewFiles(projectId, item.id);
  const files = query.data?.pages.flatMap((page) => page.files) ?? [];
  const title = t("review.drawer.files", { count: item.file_count });
  return (
    <section className="space-y-1 border-t pt-4" data-testid="source-match-files">
      <h3 className="text-sm font-semibold">{title}</h3>
      <p className="text-xs text-muted-foreground">{t("review.drawer.files_help")}</p>
      {query.isPending ? (
        <Skeleton className="h-16 w-full" />
      ) : query.isError ? (
        <Notice tone="error" data-testid="source-match-files-error">
          {problemMessage(query.error, t, { action: "review.drawer.files_failed" })}
        </Notice>
      ) : (
        <TableFrame
          scrollLabel={title}
          maxHeight="18rem"
          stickyHeader={false}
          className="border-0"
        >
          <ul className="space-y-0.5 font-mono text-xs">
            {files.map((file, index) => (
              <li key={index} className="break-all" data-testid="source-match-file">
                {file.path}
                {item.kind === "contest" ? ` (${file.library})` : null}
              </li>
            ))}
          </ul>
        </TableFrame>
      )}
      {query.hasNextPage ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={query.isFetchingNextPage}
          onClick={() => void query.fetchNextPage()}
          data-testid="source-match-files-more"
        >
          {t("review.more")}
        </Button>
      ) : null}
    </section>
  );
}
