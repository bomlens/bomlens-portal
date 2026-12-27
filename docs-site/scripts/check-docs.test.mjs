// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Each check of check-docs.mjs is given a wrong example here and has to report
// it. The last test runs the checks on this repository.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { checkAllow, checkDocs, checkFrontmatter, checkPaths, checkSidebar, HINT, ROOT } from "./check-docs.mjs";

const made = [];
after(() => made.forEach((dir) => fs.rmSync(dir, { recursive: true })));

const DOCS = "docs-site/docs";
const KO = "docs-site/i18n/ko/docusaurus-plugin-content-docs/current";

function tree(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "check-docs-"));
  made.push(root);
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  return root;
}

const repo = {
  Makefile: "dev-up:\n\ttrue\n",
  "package.json": '{"scripts": {"build": "true"}}',
  "apps/frontend/package.json": '{"scripts": {"dev": "true"}}',
  "apps/frontend/src/main.ts": "",
  "apps/backend/tasks/__init__.py": "",
  "scripts/install.sh": "",
  "apps/backend/scripts/seed.py": "",
  "apps/backend/tests/unit/test_a.py": "class TestA:\n    def test_one(self):\n        pass\n",
};

function paths(page, allow) {
  const files = { ...repo, [`${DOCS}/page.md`]: page };
  return checkPaths(tree(files), { files: Object.keys(files), allow }).problems;
}

test("references that resolve are accepted", () => {
  const page = [
    "Run `bash scripts/install.sh`, see `apps/backend/tests/` and `apps/*/scripts`.",
    "```bash",
    "cd apps/backend && python -m scripts.seed && pytest tests/unit",
    "pytest tests/unit/test_a.py::TestA::test_one[x]",
    "make dev-up && npm run build",
    "E2E=1 make dev-up dev-up V=2   # make nothing else",
    "make -C elsewhere anything",
    "python -m venv .venv && python -m app.main && python -m http.server",
    "cd apps/frontend/src && npm run dev && cd /opt/theirs && npm run build",
    "(cd apps/frontend && npm run dev) && npm run build",
    "npm --prefix apps/frontend run dev",
    "npm run \\",
    "  build",
    "bash /opt/portal/scripts/backup.sh   # a path on the server is not ours",
    "```",
    "We make every effort.",
  ].join("\n");
  assert.deepEqual(paths(page), []);
});

for (const [name, wrong] of [
  ["repository path", "`scripts/instal.sh`"],
  ["path with a placeholder", "`apps/<name>/missing.py`"],
  ["CONTRIBUTING style path", "```\n./scripts/gone.sh\n```"],
  ["pytest file", "`pytest tests/unit/test_b.py::test_one`"],
  ["pytest test name", "`tests/unit/test_a.py::test_two`"],
  ["pytest directory", "`pytest tests/integration`"],
  ["python module", "`python -m scripts.sede`"],
  ["module of our package", "`python3 -m tasks.gone`"],
  ["second make target", "`make dev-up dev-down`"],
  ["make target after a variable", "`E2E=1 make dev-down`"],
  ["make target after an empty variable", "`E2E= make dev-down`"],
  ["make target after a double-quoted value", '`ARGS="-k a b" make dev-down`'],
  ["make target after a single-quoted value", "`ARGS='-k a b' make dev-down`"],
  ["make target after a value that goes on past its quote", '`ARGS="a b"/c make dev-down`'],
  ["make target after a value with a quote inside", "`MSG=it's make dev-down`"],
  ["make target after two variables", "`(cd apps && A=1 B=\"2 3\" make dev-down)`"],
  ["npm script of the package changed to", "```bash\ncd apps/frontend\nnpm run build\n```"],
  ["npm script of the prefixed package", "`npm --prefix apps/frontend run build`"],
  ["npm script with a trailing prefix", "`npm run build --prefix apps/frontend`"],
  ["path on a continued line", "```bash\nbash \\\n  scripts/gone.sh\n```"],
  ["command split by a backslash", "```bash\nmake \\\n  dev-down\n```"],
  ["celery application", "`celery -A tasks.celery_app worker`"],
  ["make target", "```\nmake dev-down\n```"],
  ["npm script", "`npm run biuld`"],
  // Put together here so that release-refs does not read it as a real link.
  ["GitHub link", `[x](https://github.com/bomlens/bomlens-portal/blob/main/${"scripts/gone.sh"})`],
]) {
  test(`a wrong ${name} is reported`, () => {
    const problems = paths(`Text.\n\n${wrong}\n`);
    assert.equal(problems.length, 1, problems.join("\n"));
    assert.match(problems[0], /page\.md:\d+ /);
  });
}

test("a long line of assignments is read at once", () => {
  // In another process: a regular expression that backtracks cannot be stopped from this one.
  const files = { ...repo, [`${DOCS}/page.md`]: `\`\`\`bash\nA=${'"" A='.repeat(5000)}\n\`\`\`\n` };
  const root = tree(files);
  const script = [
    `import { checkPaths } from ${JSON.stringify(new URL("./check-docs.mjs", import.meta.url).href)};`,
    `checkPaths(${JSON.stringify(root)}, { files: ${JSON.stringify(Object.keys(files))} });`,
  ].join("\n");
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { timeout: 20_000, encoding: "utf8" });
  assert.equal(run.status, 0, run.error?.message ?? run.stderr);
});

test("release notes are not read and an allowed reference passes on its page only", () => {
  const files = {
    [`${DOCS}/release-notes/v1.md`]: "`scripts/gone.sh`",
    [`${KO}/page.md`]: "`scripts/own.sh`",
    [`${DOCS}/other.md`]: "`scripts/own.sh`",
  };
  const allow = { "scripts/own.sh": { reason: "theirs", pages: ["page.md"] } };
  const result = checkPaths(tree(files), { files: Object.keys(files), allow });
  assert.equal(result.problems.length, 1);
  assert.match(result.problems[0], /docs\/other\.md:1 /);
  assert.deepEqual(checkAllow({ references: allow }, result.used), []);
});

test("an allow entry needs a reason, a page and a use", () => {
  const allow = {
    references: {
      a: { reason: " ", pages: ["p.md"] },
      b: { reason: "r" },
      c: { reason: "r", pages: ["p.md", "q.md"] },
    },
  };
  const problems = checkAllow(allow, new Set(["a\np.md", "c\np.md"]));
  assert.equal(problems.length, 3, problems.join("\n"));
  assert.match(problems[0], /`a` in references has no reason/);
  assert.match(problems[1], /`b` in references names no page/);
  assert.match(problems[2], /`c` is no longer needed for q\.md/);
});

test("the sidebar has to list the pages there are, with Korean labels", () => {
  const root = tree({ [`${DOCS}/a.md`]: "", [`${DOCS}/b.md`]: "", [`${DOCS}/old.md`]: "" });
  const sidebars = {
    docs: [
      "a",
      "c",
      { type: "category", label: "More", link: { type: "generated-index", description: "d" }, items: [] },
    ],
  };
  const { problems } = checkSidebar(root, { sidebars, oldAddresses: ["docs/old"], labels: {} });
  assert.equal(problems.filter((p) => p.includes("no Korean text")).length, 3);
  assert.ok(problems.includes("sidebars.ts does not list `b`"));
  assert.ok(problems.includes("sidebars.ts lists `c`, which has no page"));
  assert.ok(!problems.some((p) => p.includes("`old`")));
  assert.equal(problems.length, 5);
});

test("a category name left in English is reported", () => {
  const root = tree({ [`${DOCS}/a.md`]: "" });
  const category = (label) => ({ type: "category", label, link: { type: "generated-index" }, items: ["a"] });
  const sidebars = { docs: [category("Reference"), category("Jenkins")] };
  const labels = {};
  for (const name of ["Reference", "Jenkins"]) {
    labels[`sidebar.docs.category.${name}`] = { message: name };
    labels[`sidebar.docs.category.${name}.link.generated-index.title`] = { message: name };
  }
  const allow = { Jenkins: { reason: "name", pages: ["sidebars.ts"] } };
  const { problems } = checkSidebar(root, { sidebars, oldAddresses: [], labels, allow });
  assert.equal(problems.length, 2, problems.join("\n"));
  assert.ok(problems.every((p) => p.includes("is the English name `Reference`")));
});

const page = (title, description, label) =>
  `---\ntitle: ${title}\ndescription: ${description}\n${label ? `sidebar_label: ${label}\n` : ""}---\n`;

test("missing fields, a missing mirror and untranslated values are reported", () => {
  const root = tree({
    [`${DOCS}/a.md`]: page("Scans", "Run a scan.", null),
    [`${KO}/a.md`]: page("Scans", "스캔을 실행합니다.", "스캔"),
    [`${DOCS}/b.md`]: page("Jenkins", "Use Jenkins.", "v1.0.0"),
    [`${KO}/b.md`]: page("Jenkins", "Jenkins를 씁니다.", "v1.0.0"),
    [`${DOCS}/c.md`]: page("C", "D", "C"),
    [`${DOCS}/d.md`]: page("D", '"  "', "D d"),
    [`${KO}/d.md`]: page("디", "설명", "디"),
    [`${KO}/e.md`]: page("이", "설명", "이"),
  });
  const allow = { Jenkins: { reason: "name", pages: ["b.md"] } };
  const { problems, used } = checkFrontmatter(root, { allow });
  assert.deepEqual(problems, [
    `${KO}/e.md has no English page`,
    `${KO}/a.md title is the English text \`Scans\``,
    `${DOCS}/a.md has no sidebar_label`,
    `${KO}/c.md is missing`,
    `${DOCS}/d.md has no description`,
  ]);
  assert.deepEqual([...used], ["Jenkins\nb.md"]);
});

test("the documentation in this repository passes", () => {
  const problems = checkDocs(ROOT);
  assert.deepEqual(problems, [], [...problems, "", HINT].join("\n"));
});
