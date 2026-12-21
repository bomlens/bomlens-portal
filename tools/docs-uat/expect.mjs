/**
 * The `expect=` grammar of docs-uat steps, shared by the runner and the lint.
 *
 * An expect value that is not recognised must never pass: the runner used to
 * fall back to "exit 0", "status 200" or plain ok for a typo, so a step could
 * keep passing without checking anything. Both callers go through here.
 */

/** Accepted `expect=` shapes per kind. A step without `expect` uses the default. */
const GRAMMAR = {
  shell: { re: /^exit:\d+$/, text: "exit:N", fallback: "exit:0" },
  api: { re: /^status:\d+$/, text: "status:N", fallback: "status:200" },
  sql: {
    re: /^(ok|rows:(>=|>|=)?\d+)$/,
    text: "rows:N | rows:>N | rows:>=N | ok",
    fallback: "rows:>0",
  },
};

/** The value a step with this kind and `expect` runs with. */
export function effectiveExpect(kind, expect) {
  return expect || GRAMMAR[kind]?.fallback;
}

/**
 * Why `expect` is not valid for `kind`, or null when it is. `expect` on a kind
 * that does not read it (ui, manual, lint) is an error too, because nothing
 * would ever check it.
 */
export function expectError(kind, expect) {
  if (expect === undefined || expect === "") return null;
  const g = GRAMMAR[kind];
  if (!g) return `kind=${kind} does not read 'expect' (got expect=${expect})`;
  if (!g.re.test(expect)) return `kind=${kind} expects ${g.text} (got expect=${expect})`;
  return null;
}

/**
 * Judge the first line of psql output against a sql `expect`. Empty output is
 * zero rows. A first line that is not a number is a failure, never a pass:
 * `SELECT id ...` prints a UUID, and comparing that as a number says nothing.
 */
export function judgeSqlOutput(expect, out) {
  const want = effectiveExpect("sql", expect);
  if (want === "ok") return { ok: true };
  const m = want.match(/^rows:(>=|>|=)?(\d+)$/);
  if (!m) return { ok: false, detail: `unrecognised sql expect '${expect}'` };
  const op = m[1] || "=";
  const n = Number(m[2]);
  const first = String(out ?? "").trim().split("\n")[0];
  const value = first === "" ? 0 : Number(first);
  if (!Number.isFinite(value)) {
    return { ok: false, detail: `first output line '${first}' is not a number; select count(*)` };
  }
  const ok = op === ">" ? value > n : op === ">=" ? value >= n : value === n;
  return ok ? { ok: true } : { ok: false, detail: `rows=${first || 0} not ${op}${n}` };
}
