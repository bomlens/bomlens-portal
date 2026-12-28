// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * A read sent before a save must not put the old value back on screen when it
 * answers after the save.
 */
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import {
  useNotificationPrefs,
  useUpdateNotificationPrefs,
} from "@/features/notifications/useNotifications";
import * as prefsApi from "@/features/notifications/api/notificationPrefsApi";
import { useUpdateFindingAssignment } from "@/features/projects/api/useUpdateFindingAssignment";
import { useRefreshTicketStatus } from "@/features/projects/api/useRefreshTicketStatus";
import { useUpdateVulnerabilityStatus } from "@/features/projects/api/useUpdateVulnerabilityStatus";
import { vulnerabilityKey } from "@/features/projects/api/useVulnerability";
import * as vulnerabilitiesApi from "@/features/projects/api/vulnerabilitiesApi";
import {
  findingsKey,
  useChangeFindingAssignment,
  useRefreshFindingTicket,
} from "@/features/projects/devsecops/findingsApi";
import { api } from "@/lib/api";
import { createQueryClient } from "@/lib/queryClient";

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function wrapperFor(client: ReturnType<typeof createQueryClient>) {
  return ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
}

/** A server whose first answer is held back until the test releases it. */
function slowFirstRead<T>(old: T, fresh: T) {
  const first = deferred<T>();
  const read = vi
    .fn<() => Promise<T>>()
    .mockImplementationOnce(() => first.promise)
    .mockImplementation(async () => fresh);
  return { read, answerFirst: () => act(async () => first.resolve(old)) };
}

describe("invalidation during a first load", () => {
  it("reads again instead of taking the answer already on its way", async () => {
    const client = createQueryClient();
    const server = slowFirstRead("old", "new");
    const { result } = renderHook(
      () => useQuery({ queryKey: ["setting"], queryFn: server.read }),
      { wrapper: wrapperFor(client) },
    );

    await act(async () => {
      void client.invalidateQueries({ queryKey: ["setting"] });
    });
    await server.answerFirst();

    await waitFor(() => expect(result.current.data).toBe("new"));
    expect(server.read).toHaveBeenCalledTimes(2);
  });

  it("leaves a load it was told not to read again", async () => {
    const client = createQueryClient();
    const server = slowFirstRead("old", "new");
    const { result } = renderHook(
      () => useQuery({ queryKey: ["setting"], queryFn: server.read }),
      { wrapper: wrapperFor(client) },
    );

    await act(async () => {
      void client.invalidateQueries({ queryKey: ["setting"], refetchType: "none" });
    });
    await server.answerFirst();

    await waitFor(() => expect(result.current.data).toBe("old"));
  });

  it("keeps a value written while a later read is on its way", async () => {
    const { client, answer } = await detailBeingReadAgain(["setting"], "old");
    client.setQueryData(["setting"], "written");

    void client.invalidateQueries({ queryKey: ["setting"] });

    expect(client.getQueryData(["setting"])).toBe("written");
    await answer();
  });

  it("leaves a fetch nothing is watching to finish", async () => {
    const client = createQueryClient();
    const server = slowFirstRead("old", "new");
    const fetched = client.fetchQuery({ queryKey: ["once"], queryFn: server.read });

    void client.invalidateQueries({ queryKey: ["once"] });
    await server.answerFirst();

    await expect(fetched).resolves.toBe("old");
  });
});

describe("a save that writes its answer into the cache", () => {
  it("keeps the saved row when a read sent earlier answers later", async () => {
    const client = createQueryClient();
    const old = { email: false } as never;
    const saved = { email: true } as never;
    const server = slowFirstRead(old, saved);
    vi.spyOn(prefsApi, "getPrefs").mockImplementation(server.read);
    vi.spyOn(prefsApi, "updatePrefs").mockResolvedValue(saved);
    const { result } = renderHook(
      () => ({ read: useNotificationPrefs(), save: useUpdateNotificationPrefs() }),
      { wrapper: wrapperFor(client) },
    );

    await act(async () => {
      await result.current.save.mutateAsync(saved);
    });
    await server.answerFirst();

    await waitFor(() => expect(result.current.read.data).toBe(saved));
  });
});

/** A detail the drawer is already showing, being read again. */
async function detailBeingReadAgain<T>(queryKey: readonly unknown[], old: T) {
  const client = createQueryClient();
  client.setQueryData(queryKey, old);
  const again = deferred<T>();
  const hook = renderHook(
    () => useQuery({ queryKey, queryFn: () => again.promise, staleTime: 0 }),
    { wrapper: wrapperFor(client) },
  );
  return { client, hook, answer: () => act(async () => again.resolve(old)) };
}

describe("a write that puts a finding's detail into the cache", () => {
  const old = { id: "f1", owner: "old" };
  const saved = { id: "f1", owner: "new", project_id: "p1" };

  it.each([
    {
      name: "assigning a vulnerability",
      queryKey: vulnerabilityKey("f1"),
      stub: () =>
        vi
          .spyOn(vulnerabilitiesApi, "updateFindingAssignment")
          .mockResolvedValue(saved as never),
      use: () => useUpdateFindingAssignment("p1"),
      variables: { findingId: "f1", body: {} },
    },
    {
      name: "assigning a security finding",
      queryKey: findingsKey("p1", "detail", "f1"),
      stub: () => vi.spyOn(api, "patch").mockResolvedValue({ data: saved }),
      use: () => useChangeFindingAssignment("p1"),
      variables: { findingId: "f1", body: {} },
    },
  ] as {
    name: string;
    queryKey: readonly unknown[];
    stub: () => unknown;
    use: () => { mutateAsync: (variables: never) => Promise<unknown> };
    variables: unknown;
  }[])("$name keeps the saved detail", async ({ queryKey, stub, use, variables }) => {
    const { client, answer } = await detailBeingReadAgain(queryKey, old);
    stub();
    const { result } = renderHook(use, { wrapper: wrapperFor(client) });

    await act(async () => {
      await result.current.mutateAsync(variables as never);
    });
    await answer();

    expect(client.getQueryData(queryKey)).toMatchObject({ owner: "new" });
  });

  it.each([
    {
      name: "a security finding",
      queryKey: findingsKey("p1", "detail", "f1"),
      stub: () =>
        vi.spyOn(api, "post").mockResolvedValue({
          data: { finding_id: "f1", ticket_status: "new" },
        }),
      use: () => useRefreshFindingTicket("p1"),
    },
    {
      name: "a vulnerability",
      queryKey: vulnerabilityKey("f1"),
      stub: () =>
        vi
          .spyOn(vulnerabilitiesApi, "refreshTicketStatus")
          .mockResolvedValue({ ticket_status: "new" } as never),
      use: () => useRefreshTicketStatus(),
    },
  ] as {
    name: string;
    queryKey: readonly unknown[];
    stub: () => unknown;
    use: () => { mutateAsync: (findingId: string) => Promise<unknown> };
  }[])("a ticket check on $name", async ({ queryKey, stub, use }) => {
    stub();
    // Shown and being read again: the older answer must not replace the result.
    const shown = await detailBeingReadAgain(queryKey, { ticket_status: "old" });
    const refresh = renderHook(use, { wrapper: wrapperFor(shown.client) });
    await act(async () => {
      await refresh.result.current.mutateAsync("f1");
    });
    await shown.answer();
    expect(shown.client.getQueryData(queryKey)).toMatchObject({
      ticket_status: "new",
    });

    // Still on its first load: it has to arrive.
    const client = createQueryClient();
    const server = slowFirstRead({ ticket_status: "old" }, { ticket_status: "old" });
    const first = renderHook(
      () => ({
        detail: useQuery({ queryKey, queryFn: server.read }),
        refresh: use(),
      }),
      { wrapper: wrapperFor(client) },
    );
    await act(async () => {
      await first.result.current.refresh.mutateAsync("f1");
    });
    await server.answerFirst();
    await waitFor(() => expect(first.result.current.detail.data).toBeDefined());
  });

  it("a status change that fails leaves the first load to arrive", async () => {
    const client = createQueryClient();
    const server = slowFirstRead(old, old);
    vi.spyOn(vulnerabilitiesApi, "updateVulnerabilityStatus").mockRejectedValue(
      new Error("conflict"),
    );
    const { result } = renderHook(
      () => ({
        detail: useQuery({
          queryKey: vulnerabilityKey("f1"),
          queryFn: server.read,
        }),
        change: useUpdateVulnerabilityStatus(),
      }),
      { wrapper: wrapperFor(client) },
    );

    await act(async () => {
      await result.current.change
        .mutateAsync({ findingId: "f1", body: { status: "fixed" } })
        .catch(() => {});
    });
    await server.answerFirst();

    await waitFor(() => expect(result.current.detail.data).toBeDefined());
  });

  // `onMutate` already cancels the reads sent before the change. This one is
  // sent while the server is still answering the change.
  it("changing a vulnerability's status keeps it over a read sent meanwhile", async () => {
    const queryKey = vulnerabilityKey("f1");
    const client = createQueryClient();
    client.setQueryData(queryKey, old);
    const write = deferred<never>();
    vi.spyOn(vulnerabilitiesApi, "updateVulnerabilityStatus").mockImplementation(
      () => write.promise,
    );
    const read = deferred<typeof old>();
    const { result } = renderHook(
      () => ({
        detail: useQuery({ queryKey, queryFn: () => read.promise, staleTime: Infinity }),
        change: useUpdateVulnerabilityStatus(),
      }),
      { wrapper: wrapperFor(client) },
    );

    await act(async () => {
      result.current.change.mutate({ findingId: "f1", body: { status: "fixed" } });
    });
    await act(async () => {
      void result.current.detail.refetch();
    });
    await act(async () => write.resolve(saved as never));
    await act(async () => read.resolve(old));

    expect(client.getQueryData(queryKey)).toMatchObject({ owner: "new" });
  });
});
