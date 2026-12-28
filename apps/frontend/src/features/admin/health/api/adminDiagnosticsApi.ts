// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `GET /v1/admin/diagnostics`: one JSON file about the state of the
 * installation, made on request.
 *
 * Super admin only; the server answers one request at a time and gives up on
 * whatever has not answered within 20 seconds.
 */
import { api } from "@/lib/api";
import { parseContentDispositionFilename, triggerBlobDownload } from "@/lib/download";
import { readBlobText } from "@/lib/problem";

/**
 * How long the screen waits. Longer than the server's own 20 seconds, so that
 * a slow installation still gets its file and a dead one gets an answer.
 */
export const DIAGNOSTICS_TIMEOUT_MS = 60_000;

/** Makes the same file on the server, also while the database is down. */
export const DIAGNOSTICS_COMMAND =
  "docker-compose exec -T backend python -m scripts.diagnostics > diagnostics.json";

/** The parts of the file. Pinned to `tests/contracts/diagnostics.json`. */
export const DIAGNOSTICS_SECTIONS = [
  "versions",
  "health",
  "vulnerability_database",
  "scheduled_tasks",
  "queues",
  "workers",
  "disk",
  "scans",
  "finished_scans",
  "scan_stages",
  "settings",
  "scale",
] as const;
export type DiagnosticsSection = (typeof DIAGNOSTICS_SECTIONS)[number];

/** The parts the file itself says could not be read in full. */
async function incompleteSections(file: Blob): Promise<DiagnosticsSection[]> {
  try {
    const { incomplete_sections: named } = JSON.parse(await readBlobText(file)) as {
      incomplete_sections: unknown[];
    };
    return DIAGNOSTICS_SECTIONS.filter((section) => named.includes(section));
  } catch {
    // The file is on its way to the disk either way.
    return [];
  }
}

/** Save the file and return the parts that are missing from it. */
export async function downloadDiagnostics(
  signal?: AbortSignal,
): Promise<DiagnosticsSection[]> {
  const response = await api.get<Blob>("/v1/admin/diagnostics", {
    responseType: "blob",
    timeout: DIAGNOSTICS_TIMEOUT_MS,
    signal,
  });
  const named = parseContentDispositionFilename(
    (response.headers as Record<string, string | undefined>)["content-disposition"],
  );
  triggerBlobDownload(response.data, named ?? "bomlens-portal-diagnostics.json");
  return incompleteSections(response.data);
}
