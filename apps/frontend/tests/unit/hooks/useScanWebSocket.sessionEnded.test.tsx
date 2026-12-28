// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * A scan stream whose sign-in ended while it was open (1008 `session_ended`).
 *
 * The browser may hold a newer session, because every tab shares one refresh
 * cookie, so the hook asks for a new token before it signs anybody out. The
 * renewal is the real one in `lib/api`, over a stubbed axios adapter.
 */
import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import type { AxiosResponse, InternalAxiosRequestConfig } from "axios";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AuthExpiredListener } from "@/components/AuthExpiredListener";
import { useScanWebSocket } from "@/hooks/useScanWebSocket";
import { api } from "@/lib/api";
import { AUTH_CHANNEL_NAME, bindAuthBroadcast } from "@/lib/authBroadcast";
import { useAuthStore } from "@/stores/authStore";

class FakeSocket {
  static instances: FakeSocket[] = [];
  readyState = 0;
  sent: string[] = [];
  onopen: ((ev?: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;

  constructor(public url: string) {
    FakeSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(data);
  }

  close() {
    this.readyState = 3;
  }

  /** Accepted by the server: the auth frame goes out, the first frame comes. */
  __stream() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
    this.onmessage?.(
      new MessageEvent("message", {
        data: JSON.stringify({ percent: 40, step: "cdxgen", ts: "2026-12-27T00:00:00Z" }),
      }),
    );
  }

  __refuse(code: number, reason: string) {
    this.readyState = 3;
    this.onclose?.({ code, reason, wasClean: true } as CloseEvent);
  }
}

const socketFactory = (url: string) => new FakeSocket(url) as unknown as WebSocket;

/** An unsigned token of that user. The client only reads its `sub`. */
function tokenOf(userId: string, label: string): string {
  return `${label}.${btoa(JSON.stringify({ sub: userId }))}.example`;
}

const originalAdapter = api.defaults.adapter;
let renewals: number;
/** What the refresh endpoint does; each call is counted before it runs. */
let answer: (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;

function renewed(config: InternalAxiosRequestConfig): Promise<AxiosResponse> {
  return Promise.resolve({
    status: 200,
    statusText: "OK",
    headers: {},
    config,
    data: { access_token: tokenOf("alice", `renewed-${renewals}`) },
  });
}

function refused(config: InternalAxiosRequestConfig): Promise<AxiosResponse> {
  const response = { status: 401, statusText: "", headers: {}, config, data: {} };
  return Promise.reject(
    Object.assign(new Error("401"), { isAxiosError: true, config, response }),
  );
}

let unbind: () => void;
let otherTab: BroadcastChannel;
let heardByOtherTab: unknown[];
const expired = vi.fn();

beforeEach(() => {
  FakeSocket.instances = [];
  renewals = 0;
  answer = renewed;
  api.defaults.adapter = (config) => {
    expect(config.url).toBe("/auth/refresh");
    renewals += 1;
    return answer(config);
  };
  useAuthStore.setState({
    user: {
      id: "alice",
      email: "alice@example.com",
      displayName: "Alice",
      role: "developer",
      isActive: true,
      isSuperuser: false,
      teamId: null,
    },
    accessToken: tokenOf("alice", "first"),
    status: "authenticated",
    isAuthenticated: true,
  });
  unbind = bindAuthBroadcast();
  heardByOtherTab = [];
  otherTab = new BroadcastChannel(AUTH_CHANNEL_NAME);
  otherTab.onmessage = (event) => heardByOtherTab.push(event.data);
  expired.mockClear();
  window.addEventListener("auth:expired", expired);
});

afterEach(() => {
  window.removeEventListener("auth:expired", expired);
  unbind();
  otherTab.close();
  api.defaults.adapter = originalAdapter;
  useAuthStore.getState().reset();
});

/** Let promises and any posted message through. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 30));
  });
}

function sentToken(socket: FakeSocket): unknown {
  return (JSON.parse(socket.sent[0]) as { token: unknown }).token;
}

describe("a scan stream whose sign-in ended", () => {
  it("goes on with the session another tab signed in to, and tells no tab to sign out", async () => {
    const { result } = renderHook(() => useScanWebSocket("scan-1", { socketFactory }));
    act(() => FakeSocket.instances[0].__stream());

    act(() => FakeSocket.instances[0].__refuse(1008, "session_ended"));
    await waitFor(() => expect(FakeSocket.instances).toHaveLength(2));
    act(() => FakeSocket.instances[1].__stream());
    await settle();

    expect(sentToken(FakeSocket.instances[1])).toBe(tokenOf("alice", "renewed-1"));
    expect(result.current.state).toBe("open");
    expect(renewals).toBe(1);
    expect(expired).not.toHaveBeenCalled();
    expect(useAuthStore.getState().user?.id).toBe("alice");
    expect(heardByOtherTab).toEqual([]);
  });

  it("goes to the sign-in screen when the session is really over", async () => {
    answer = refused;
    function Scan() {
      useScanWebSocket("scan-1", { socketFactory });
      return <div data-testid="scan" />;
    }
    render(
      <MemoryRouter initialEntries={["/scans/scan-1"]}>
        <AuthExpiredListener />
        <Routes>
          <Route path="/scans/:id" element={<Scan />} />
          <Route path="/login" element={<div data-testid="login" />} />
        </Routes>
      </MemoryRouter>,
    );
    act(() => FakeSocket.instances[0].__stream());

    act(() => FakeSocket.instances[0].__refuse(1008, "session_ended"));

    expect(await screen.findByTestId("login")).toBeInTheDocument();
    await settle();
    expect(useAuthStore.getState().user).toBeNull();
    expect(renewals).toBe(1);
    expect(expired).toHaveBeenCalledTimes(1);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it.each(["session_ended", "auth_inactive"])(
    "renews once, not again when the new connection is refused with %s",
    async (reason) => {
      renderHook(() => useScanWebSocket("scan-1", { socketFactory }));
      act(() => FakeSocket.instances[0].__stream());
      act(() => FakeSocket.instances[0].__refuse(1008, "session_ended"));
      await waitFor(() => expect(FakeSocket.instances).toHaveLength(2));

      act(() => FakeSocket.instances[1].__refuse(1008, reason));
      await settle();

      expect(renewals).toBe(1);
      expect(expired).toHaveBeenCalledTimes(1);
      expect(FakeSocket.instances).toHaveLength(2);
    },
  );

  it.each(["auth_invalid", "auth_inactive"])(
    "renews when a reconnection is refused with %s, and tells no other tab",
    async (reason) => {
      // The access token ran out while the stream was open, then it dropped.
      const { result } = renderHook(() => useScanWebSocket("scan-1", { socketFactory }));
      act(() => FakeSocket.instances[0].__stream());
      act(() => FakeSocket.instances[0].__refuse(1006, ""));
      act(() => result.current.reconnect());
      await waitFor(() => expect(FakeSocket.instances).toHaveLength(2));

      act(() => FakeSocket.instances[1].__refuse(1008, reason));
      await waitFor(() => expect(FakeSocket.instances).toHaveLength(3));
      act(() => FakeSocket.instances[2].__stream());
      await settle();

      expect(renewals).toBe(1);
      expect(sentToken(FakeSocket.instances[2])).toBe(tokenOf("alice", "renewed-1"));
      expect(expired).not.toHaveBeenCalled();
      expect(heardByOtherTab).toEqual([]);
    },
  );

  it("renews once when the very first connection is refused, and again", async () => {
    renderHook(() => useScanWebSocket("scan-1", { socketFactory }));

    act(() => FakeSocket.instances[0].__refuse(1008, "auth_invalid"));
    await waitFor(() => expect(FakeSocket.instances).toHaveLength(2));
    act(() => FakeSocket.instances[1].__refuse(1008, "auth_invalid"));
    await settle();

    expect(renewals).toBe(1);
    expect(expired).toHaveBeenCalledTimes(1);
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it("renews again for a later ending, once the new stream has worked", async () => {
    renderHook(() => useScanWebSocket("scan-1", { socketFactory }));
    for (const round of [0, 1]) {
      act(() => FakeSocket.instances[round].__stream());
      act(() => FakeSocket.instances[round].__refuse(1008, "session_ended"));
      await waitFor(() => expect(FakeSocket.instances).toHaveLength(round + 2));
    }

    expect(renewals).toBe(2);
    expect(expired).not.toHaveBeenCalled();
  });

  it("opens nothing with the old token while the renewal is under way", async () => {
    let finish = () => {};
    answer = (config) =>
      new Promise((resolve) => {
        finish = () => resolve(renewed(config));
      });
    const { result } = renderHook(() => useScanWebSocket("scan-1", { socketFactory }));
    act(() => FakeSocket.instances[0].__stream());
    act(() => FakeSocket.instances[0].__refuse(1008, "session_ended"));
    await waitFor(() => expect(renewals).toBe(1));

    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
      result.current.reconnect();
    });
    expect(FakeSocket.instances).toHaveLength(1);

    finish();
    await waitFor(() => expect(FakeSocket.instances).toHaveLength(2));
  });

  it("leaves the next scan's stream alone when the renewal finishes late", async () => {
    let finish = () => {};
    answer = (config) =>
      new Promise((resolve) => {
        finish = () => resolve(renewed(config));
      });
    const { rerender } = renderHook(
      ({ id }) => useScanWebSocket(id, { socketFactory, urlBuilder: (scan) => scan }),
      { initialProps: { id: "scan-1" } },
    );
    act(() => FakeSocket.instances[0].__stream());
    act(() => FakeSocket.instances[0].__refuse(1008, "session_ended"));
    await waitFor(() => expect(renewals).toBe(1));

    rerender({ id: "scan-2" });
    finish();
    await settle();

    expect(FakeSocket.instances.map((socket) => socket.url)).toEqual(["scan-1", "scan-2"]);
  });

  it.each([
    [4403, "forbidden"],
    [4404, "scan_not_found"],
  ])("does not sign anybody out when only the scan is out of reach (%s)", async (code, reason) => {
    const onNonTerminalClose = vi.fn();
    const { result } = renderHook(() =>
      useScanWebSocket("scan-1", { socketFactory, onNonTerminalClose }),
    );
    act(() => FakeSocket.instances[0].__stream());

    act(() => FakeSocket.instances[0].__refuse(code, reason));
    await settle();

    expect(result.current.gaveUp).toBe(true);
    expect(onNonTerminalClose).toHaveBeenCalledWith(code);
    expect(renewals).toBe(0);
    expect(expired).not.toHaveBeenCalled();
    expect(useAuthStore.getState().user?.id).toBe("alice");
    expect(FakeSocket.instances).toHaveLength(1);
  });
});
