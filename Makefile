# BomLens Portal — operator make targets.
#
# Thin wrappers around docker-compose for routine dev-stack operations.
# Targets are grouped:
#   dev-up / dev-down                — bring the stack up / down
#   dev-rebuild-worker               — recover from a stale worker image
#   dev-reset                        — destroy + recreate (delegates to script)
#   dev-logs / dev-ps                — tail logs / list services
#
# Required: docker-compose V1 (hyphen). CLAUDE.md core rule #10.

COMPOSE        := docker-compose -f docker-compose.dev.yml
WORKER         := celery-worker
FRONTEND_DIR   := apps/frontend
SCREENSHOT_DIR := docs-site/static/img/screenshots
SCREENSHOT_STAGING := $(SCREENSHOT_DIR)/staging
WALKTHROUGH_DIR := docs-site/static/img/walkthroughs
WALKTHROUGH_RAW  := apps/frontend/tests/walkthroughs/.output

.DEFAULT_GOAL := help

.PHONY: help
help:
	@echo "BomLens Portal — dev-stack targets"
	@echo "  make dev-up                bring up the dev stack (detached)"
	@echo "  make dev-down              stop the dev stack (preserves volumes)"
	@echo "  make dev-rebuild-worker    rebuild celery-worker --no-cache + force-recreate"
	@echo "  make dev-reset             scripts/dev-reset.sh (destroys volumes!)"
	@echo "  make dev-reset-rebuild     dev-reset + worker rebuild + e2e seed"
	@echo "  make dev-logs              tail backend + worker logs"
	@echo "  make dev-ps                list service health"
	@echo ""
	@echo "Static checks (CI's lint / typecheck / shellcheck jobs, NOT the tests)"
	@echo "  make static-checks         every static check CI runs"
	@echo "  make static-checks-backend ruff + mypy + ai-review selftest ONLY"
	@echo "  make static-checks-frontend eslint, tsc, i18n, tokens, repo linters ONLY"
	@echo "  make static-checks-scripts shellcheck ONLY"
	@echo "                             green here is not a green CI: the test,"
	@echo "                             e2e and build jobs are out of scope"
	@echo ""
	@echo "Guide screenshot capture (Playwright)"
	@echo "  make screenshots-capture   regenerate guide PNGs via tests/screenshots/"
	@echo "  make screenshots-clean     remove staging captures (keeps committed assets)"
	@echo ""
	@echo "Animated walkthroughs (Playwright + ffmpeg)"
	@echo "  make walkthroughs-capture  record webm via tests/walkthroughs/"
	@echo "  make walkthroughs-encode   convert webm to mp4 + gif under $(WALKTHROUGH_DIR)/"

# ER62: one entry point for CI's STATIC checks, so nobody has to decide per
# change which of them are worth running. Deciding by the shape of a change is
# how a test-only edit skips mypy.
#
# Named "static-checks" and not "local CI" on purpose. It runs the lint,
# typecheck and shellcheck jobs; the test, e2e, coverage and build jobs need a
# database, browsers or an image and are out of scope. A name promising CI
# would invite the surprise this exists to prevent.
#
# The command list lives in tools/static-checks/run.py and is compared against
# .github/workflows/ci.yml by tests/unit/test_static_checks_match_ci.py, which
# also asserts every job in that workflow is either covered or excluded with a
# reason. It cannot fall behind CI without a test failing.
#
# A missing tool FAILS rather than being skipped: a run that quietly covered
# less than it appears to and still ended green would be worse than no target.
.PHONY: static-checks
static-checks:
	@python3 tools/static-checks/run.py --scope all

# Named for their scope. Passing one of these is not passing even the static
# checks, and the runner says so on its last line.
.PHONY: static-checks-backend
static-checks-backend:
	@python3 tools/static-checks/run.py --scope backend

.PHONY: static-checks-frontend
static-checks-frontend:
	@python3 tools/static-checks/run.py --scope frontend

.PHONY: static-checks-scripts
static-checks-scripts:
	@python3 tools/static-checks/run.py --scope scripts

.PHONY: dev-up
dev-up:
	$(COMPOSE) up -d

.PHONY: dev-down
dev-down:
	$(COMPOSE) down

.PHONY: dev-rebuild-worker
dev-rebuild-worker:
	$(COMPOSE) build --no-cache $(WORKER)
	$(COMPOSE) up -d --force-recreate $(WORKER)

.PHONY: dev-reset
dev-reset:
	bash scripts/dev-reset.sh

.PHONY: dev-reset-rebuild
dev-reset-rebuild:
	bash scripts/dev-reset.sh --rebuild-worker --seed --no-prompt

.PHONY: dev-logs
dev-logs:
	$(COMPOSE) logs -f backend $(WORKER)

.PHONY: dev-ps
dev-ps:
	$(COMPOSE) ps

# ────────────────────────────────────────────────────────────────────
# Guide screenshot capture
#
# Drives `tests/screenshots/capture.spec.ts` via the dedicated Playwright
# config (`playwright.screenshots.config.ts`) so the e2e CI matrix never
# triggers a capture run accidentally. Output PNGs land directly under
# `$(SCREENSHOT_DIR)/` so the EN + KO Markdown share a single asset via
# the absolute `/img/screenshots/<file>.png` reference.
#
# Pre-requisites:
#   - docker-compose dev stack healthy (the SPA must render against the
#     real backend; `make dev-up` is enough for fresh stacks).
#   - python3 on PATH for the seed helper (apps/frontend/tests/_harness/seed.ts).
#
# NOT the way to refresh what ships (R1-7). Capture the committed assets on
# CI:
#
#   gh workflow run ui-gates.yml --ref <branch> -f capture_screenshots=true
#   gh run download <id> -n doc-screenshots
#
# The runner seeds from an empty database. A developer's stack carries every
# project any previous run created, and capturing there put "APPROVALS
# WAITING 213" and ten seeded project names into the user guide. This target
# stays for checking a single screen while working on it — look at what it
# produces, do not commit it.
# ────────────────────────────────────────────────────────────────────

.PHONY: screenshots-capture
screenshots-capture:
	cd $(FRONTEND_DIR) && npx playwright test --config=playwright.screenshots.config.ts

.PHONY: screenshots-clean
screenshots-clean:
	rm -rf $(SCREENSHOT_STAGING)
	@echo "removed $(SCREENSHOT_STAGING) (committed assets under $(SCREENSHOT_DIR) untouched)"

# PNG compression for the committed guide pictures, the same step CI runs on a
# captured set. tools/screenshot-optimize/optimize.py keeps the smallest file
# that still has every color of the original (severity marks, panel tints) and
# leaves a picture lossless when no setting does. It runs in a throwaway Alpine
# container, so pngquant, optipng and Pillow need not be installed on the host,
# and replaces the files in place. The originals live only inside the container,
# and a failure part way leaves each file either optimized or as it was.
# DOCKER_RUN_FLAGS takes extra `docker run` options, such as CPU limits.
.PHONY: screenshots-optimize
screenshots-optimize:
	@docker run --rm $(DOCKER_RUN_FLAGS) \
		-v $(PWD)/$(SCREENSHOT_DIR):/work \
		-v $(PWD)/tools/screenshot-optimize:/tool:ro \
		alpine:3.20 \
		sh -c 'apk add --no-cache python3 py3-pillow pngquant optipng >/dev/null && \
		       mkdir /originals && cp /work/*.png /originals/ && \
		       PYTHONDONTWRITEBYTECODE=1 python3 /tool/optimize.py /originals /work'
	@echo
	@# Single quotes, not backticks. Backticks in a recipe are command
	@# substitution: this line used to RUN `git diff --stat` and, worse,
	@# `make screenshots-capture` — so optimising the assets silently
	@# recaptured them from the local database, overwriting a set that had
	@# just been pulled from CI. The message said "re-run if you suspect a
	@# regression" while re-running unconditionally.
	@echo "screenshots-optimize done. Review with 'git diff --stat'."

# Marathon bundle 9 (4c) — Animated walkthroughs.
#
# Two-step pipeline:
#   1. ``walkthroughs-capture`` — runs the dedicated Playwright config
#      that records each spec as a webm (1440x900, video=on).
#   2. ``walkthroughs-encode``  — postprocesses the webm files into
#      mp4 (h264 baseline, ~700kbps, suitable for the docs <video>
#      tag) + a low-FPS gif preview (24fps -> 12fps decimate, palette
#      generation for sub-2MB output).
#
# Why two targets and not one: capture runs against the dev stack and
# may need re-runs while iterating on the user flow. Encode is purely
# CPU-bound and benefits from caching across iterations once the
# webm is captured cleanly. Splitting also lets CI run encode-only
# on artifact uploaded by an operator (no headless browser needed).
#
# The encode step pairs each spec's webm with the slug declared in
# the spec via ``test.info().annotations.push({type: "slug", ...})``.
# The slug lives in ``test-results.json`` next to the video. We avoid
# the brittle dance with Playwright's auto-generated test-output
# directory names — slug-driven naming is stable across spec renames.
.PHONY: walkthroughs-capture
walkthroughs-capture:
	cd $(FRONTEND_DIR) && npx playwright test --config=playwright.walkthroughs.config.ts

.PHONY: walkthroughs-encode
walkthroughs-encode:
	@bash scripts/encode-walkthroughs.sh "$(WALKTHROUGH_RAW)" "$(WALKTHROUGH_DIR)"

.PHONY: walkthroughs-clean
walkthroughs-clean:
	rm -rf $(WALKTHROUGH_RAW)
	@echo "removed $(WALKTHROUGH_RAW) (committed assets under $(WALKTHROUGH_DIR) untouched)"
