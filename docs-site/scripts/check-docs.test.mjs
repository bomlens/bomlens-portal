// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Each check of check-docs.mjs is given a wrong example here and has to report
// it. The last test runs the checks on this repository.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { checkDocs, checkFrontmatter, checkPaths, checkSidebar, ROOT } from "./check-docs.mjs";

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
  ["celery application", "`celery -A tasks.celery_app worker`"],
  ["make target", "```\nmake dev-down\n```"],
  ["npm script", "`npm run biuld`"],
  ["GitHub link", "[x](https://github.com/bomlens/bomlens-portal/blob/main/scripts/gone.sh)"],
]) {
  test(`a wrong ${name} is reported`, () => {
    const problems = paths(`Text.\n\n${wrong}\n`);
    assert.equal(problems.length, 1, problems.join("\n"));
    assert.match(problems[0], /page\.md:\d+ /);
  });
}

test("release notes are not read and an allowed reference passes", () => {
  const files = { [`${DOCS}/release-notes/v1.md`]: "`scripts/gone.sh`", [`${KO}/page.md`]: "`scripts/own.sh`" };
  const root = tree(files);
  const result = checkPaths(root, { files: Object.keys(files), allow: { "scripts/own.sh": "theirs" } });
  assert.deepEqual(result.problems, []);
  assert.deepEqual([...result.used], ["scripts/own.sh"]);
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
  const problems = checkSidebar(root, { sidebars, oldAddresses: ["docs/old"], labels: {} });
  assert.equal(problems.filter((p) => p.includes("no Korean text")).length, 3);
  assert.ok(problems.includes("sidebars.ts does not list `b`"));
  assert.ok(problems.includes("sidebars.ts lists `c`, which has no page"));
  assert.ok(!problems.some((p) => p.includes("`old`")));
  assert.equal(problems.length, 5);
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
  });
  const { problems, used } = checkFrontmatter(root, { allow: { Jenkins: "name" } });
  assert.deepEqual(problems, [
    `${KO}/a.md title is the English text \`Scans\``,
    `${DOCS}/a.md has no sidebar_label`,
    `${KO}/c.md is missing`,
  ]);
  assert.deepEqual([...used], ["Jenkins"]);
});

test("the documentation in this repository passes", () => {
  assert.deepEqual(checkDocs(ROOT), []);
});
