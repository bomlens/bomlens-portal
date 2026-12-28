// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The diagnostics button: what is said before the file is made, that it is
 * asked for once per press, and what a reader is told when it did not work.
 */
import { onlineManager, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import contract from "../../../../../../../tests/contracts/diagnostics.json";
import {
  DIAGNOSTICS_COMMAND,
  DIAGNOSTICS_SECTIONS,
  DIAGNOSTICS_TIMEOUT_MS,
} from "@/features/admin/health/api/adminDiagnosticsApi";
import { DiagnosticsDownload } from "@/features/admin/health/DiagnosticsDownload";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";
import { api } from "@/lib/api";
import * as download from "@/lib/download";
import { ProblemError } from "@/lib/problem";
import { createQueryClient } from "@/lib/queryClient";
import * as toastBus from "@/lib/toastBus";

const get = vi.spyOn(api, "get");
const save = vi.spyOn(download, "triggerBlobDownload").mockImplementation(() => {});

function answer(incomplete: unknown) {
  return {
    data: new Blob([JSON.stringify({ incomplete_sections: incomplete })]),
    headers: {
      "content-disposition":
        'attachment; filename="bomlens-portal-diagnostics-20261226T101500Z.json"',
    },
  };
}

function problem(status: number, retryAfterSeconds: number | null = null) {
  return new ProblemError("internal words", {
    status,
    title: "internal words",
    detail: "internal words",
    problem: null,
    retryAfterSeconds,
  });
}

async function openDialog() {
  const user = userEvent.setup();
  // The application's own client, with its retries and its error toast.
  render(
    <QueryClientProvider client={createQueryClient()}>
      <DiagnosticsDownload />
    </QueryClientProvider>,
  );
  await user.click(screen.getByTestId("admin-diagnostics-open"));
  await screen.findByTestId("admin-diagnostics-dialog");
  return user;
}

async function press() {
  const user = await openDialog();
  await user.click(screen.getByTestId("admin-diagnostics-submit"));
  return user;
}

describe("DiagnosticsDownload", () => {
  beforeEach(() => {
    get.mockReset();
    save.mockClear();
  });
  afterEach(() => {
    onlineManager.setOnline(true);
  });

  it("says what is in the file and what is not before asking for it", async () => {
    await openDialog();
    expect(screen.getByTestId("admin-diagnostics-included").children).toHaveLength(6);
    expect(screen.getByTestId("admin-diagnostics-excluded").children).toHaveLength(4);
    expect(get).not.toHaveBeenCalled();
  });

  it("saves the file under the server's name, with one request", async () => {
    get.mockResolvedValue(answer([]));
    await press();
    await screen.findByTestId("admin-diagnostics-done");
    expect(get).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledWith(
      "/v1/admin/diagnostics",
      expect.objectContaining({ responseType: "blob", timeout: DIAGNOSTICS_TIMEOUT_MS }),
    );
    expect(save).toHaveBeenCalledTimes(1);
    expect(save.mock.calls[0][1]).toBe("bomlens-portal-diagnostics-20261226T101500Z.json");
  });

  it("waits longer than the server works on it", () => {
    // services/diagnostics_service.py: TOTAL_SECONDS
    expect(DIAGNOSTICS_TIMEOUT_MS).toBeGreaterThan(2 * 20_000);
  });

  it("names the parts that are missing, after saving the file", async () => {
    get.mockResolvedValue(answer(["disk", "queues", "something new"]));
    await press();
    const notice = await screen.findByTestId("admin-diagnostics-incomplete");
    const shown = [...notice.querySelectorAll("[data-section]")].map((item) =>
      item.getAttribute("data-section"),
    );
    expect(shown).toEqual(["queues", "disk"]);
    expect(save).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["no answer", problem(0)],
    ["a 500", problem(500)],
    ["a 503", problem(503)],
    ["a 504 of the proxy", problem(504)],
  ])("points to the command on the server after %s", async (_case, error) => {
    get.mockRejectedValue(error);
    await press();
    const notice = await screen.findByTestId("admin-diagnostics-error");
    expect(notice).toHaveAttribute("data-reason", "server");
    expect(screen.getByTestId("admin-diagnostics-command")).toHaveTextContent(
      DIAGNOSTICS_COMMAND,
    );
    // Helm, and a container that does not stay up, need another command.
    expect(screen.getByTestId("admin-diagnostics-guide")).toHaveAttribute(
      "href",
      expect.stringMatching(/\/docs\/admin-guide\/disk-and-health#diagnostics-command$/),
    );
    expect(notice).not.toHaveTextContent("internal words");
    expect(get).toHaveBeenCalledTimes(1);
    expect(save).not.toHaveBeenCalled();
  });

  it("says how long to wait while another one is made", async () => {
    get.mockRejectedValue(problem(429, 17));
    await press();
    const notice = await screen.findByTestId("admin-diagnostics-error");
    expect(notice).toHaveAttribute("data-reason", "busy");
    expect(notice).toHaveTextContent("17");
    expect(screen.queryByTestId("admin-diagnostics-command")).toBeNull();
  });

  it("does not offer the command to someone who may not have the file", async () => {
    get.mockRejectedValue(problem(404));
    await press();
    expect(await screen.findByTestId("admin-diagnostics-error")).toHaveAttribute(
      "data-reason",
      "refused",
    );
    expect(screen.queryByTestId("admin-diagnostics-command")).toBeNull();
  });

  it("does not keep a request for when the network is back", async () => {
    onlineManager.setOnline(false);
    get.mockRejectedValue(problem(0));
    await press();
    await screen.findByTestId("admin-diagnostics-error");
    act(() => onlineManager.setOnline(true));
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("says it in the dialog alone, without the error toast", async () => {
    const toast = vi.spyOn(toastBus, "dispatchToast");
    get.mockRejectedValue(problem(500));
    await press();
    await screen.findByTestId("admin-diagnostics-error");
    expect(toast).not.toHaveBeenCalled();
  });

  it("gives up on the file when the page is left", async () => {
    let signal: AbortSignal | undefined;
    get.mockImplementation((_url, config) => {
      signal = config?.signal as AbortSignal;
      return new Promise(() => {});
    });
    await press();
    expect(signal?.aborted).toBe(false);
    cleanup();
    expect(signal?.aborted).toBe(true);
  });

  it("gives up on the file when the dialog is closed", async () => {
    let signal: AbortSignal | undefined;
    get.mockImplementation((_url, config) => {
      signal = config?.signal as AbortSignal;
      return new Promise(() => {});
    });
    const user = await press();
    expect(screen.getByTestId("admin-diagnostics-submit")).toBeDisabled();
    await user.click(screen.getByTestId("admin-diagnostics-close"));
    await waitFor(() => expect(signal?.aborted).toBe(true));

    // Opened again, it starts over.
    await user.click(screen.getByTestId("admin-diagnostics-open"));
    expect(await screen.findByTestId("admin-diagnostics-submit")).toBeEnabled();
    expect(get).toHaveBeenCalledTimes(1);
  });
});

describe("the words for the file", () => {
  it("lists the sections the server names", () => {
    expect([...DIAGNOSTICS_SECTIONS]).toEqual(contract.sections);
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("names every section (%s)", (_language, words) => {
    const sections = words.admin.health.diagnostics.section;
    expect(Object.keys(sections).sort()).toEqual([...contract.sections].sort());
  });
});
