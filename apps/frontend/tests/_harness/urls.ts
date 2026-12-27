// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Where the harnesses find the app and the API.
 *
 * The one place that names the dev-stack ports. A harness that carried its own
 * copy ignored `PLAYWRIGHT_BASE_URL`, so a run aimed at a stack on other ports
 * drove whatever else was listening on the default ones.
 */

/** The single-page app. */
export const DEFAULT_BASE_URL =
  process.env.PLAYWRIGHT_BASE_URL ?? "http://localhost:5173";

/** The API, for the helpers that call it without going through the app. */
export const DEFAULT_API_URL =
  process.env.E2E_BACKEND_URL ??
  process.env.BACKEND_BASE_URL ??
  process.env.VITE_API_BASE_URL ??
  "http://localhost:8000";
