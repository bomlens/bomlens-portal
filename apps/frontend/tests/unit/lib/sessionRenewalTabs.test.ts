// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Tabs that renew the shared session at the same moment.
 *
 * A tab is a fresh copy of `lib/api`. The server below does what the real one
 * does: each renewal replaces the cookie, and one with a spent cookie ends
 * every session of the account.
 */
import type { InternalAxiosRequestConfig } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type Grant = () => Promise<unknown>;

/** The browser's lock manager: one holder, the others in order. */
function lockManager() {
  const queue: Array<() => void> = [];
  let held = false;
  const next = () => {
    if (!held) queue.shift()?.();
  };
  return {
    request(_name: string, options: { signal?: AbortSignal }, run: Grant) {
      return new Promise((resolve, reject) => {
        const grant = () => {
          held = true;
          new Promise((done) => done(run()))
            .then(resolve, reject)
            .finally(() => {
              held = false;
              next();
            });
        };
        options.signal?.addEventListener("abort", () => {
          const place = queue.indexOf(grant);
          if (place < 0) return;
          queue.splice(place, 1);
          reject(new DOMException("aborted", "AbortError"));
        });
        queue.push(grant);
        next();
      });
    },
  };
}

let cookie: number;
let sessionsEnded: boolean;
let answerAfterMs: number;

async function server(config: InternalAxiosRequestConfig) {
  const sent = cookie;
  await new Promise((resolve) => setTimeout(resolve, answerAfterMs));
  if (sent !== cookie || sessionsEnded) {
    sessionsEnded = true;
    throw Object.assign(new Error("401"), {
      isAxiosError: true,
      config,
      response: { status: 401, statusText: "", headers: {}, config, data: {} },
    });
  }
  cookie += 1;
  return {
    status: 200,
    statusText: "OK",
    headers: {},
    config,
    data: { access_token: `token-${cookie}` },
  };
}

async function tab() {
  vi.resetModules();
  const { api, refreshOnce } = await import("@/lib/api");
  api.defaults.adapter = server;
  return refreshOnce;
}

function browserWith(locks: unknown) {
  Object.defineProperty(navigator, "locks", { value: locks, configurable: true });
}

beforeEach(() => {
  cookie = 1;
  sessionsEnded = false;
  answerAfterMs = 5;
});

afterEach(() => {
  vi.useRealTimers();
  Reflect.deleteProperty(navigator, "locks");
});

describe("session renewal in several tabs", () => {
  it("renews one tab after the other, each with the current cookie", async () => {
    browserWith(lockManager());
    const tabs = [await tab(), await tab(), await tab()];

    const tokens = await Promise.all(tabs.map((renew) => renew()));

    expect(tokens).toEqual(["token-2", "token-3", "token-4"]);
    expect(sessionsEnded).toBe(false);
  });

  it("lets the next tab renew after one was refused", async () => {
    browserWith(lockManager());
    const [first, second] = [await tab(), await tab()];
    sessionsEnded = true;

    await expect(first()).rejects.toThrow();
    sessionsEnded = false;

    await expect(second()).resolves.toBe("token-2");
  });

  it("goes ahead when the lock is never released", async () => {
    vi.useFakeTimers();
    const locks = lockManager();
    void locks.request("", {}, () => new Promise(() => {}));
    browserWith(locks);
    const renew = await tab();

    const renewed = renew();
    await vi.advanceTimersByTimeAsync(59_900);
    expect(cookie).toBe(1);
    await vi.advanceTimersByTimeAsync(200);

    await expect(renewed).resolves.toBe("token-2");
  });

  it("limits the request, for less time than the others wait", async () => {
    browserWith(lockManager());
    const renew = await tab();
    const { api } = await import("@/lib/api");
    const adapter = vi.fn(server);
    api.defaults.adapter = adapter;

    await renew();

    expect(adapter.mock.calls[0][0].timeout).toBe(30_000);
  });

  it("keeps the order behind a renewal that takes long", async () => {
    vi.useFakeTimers();
    answerAfterMs = 14_000;
    browserWith(lockManager());
    const tabs = [await tab(), await tab(), await tab(), await tab()];

    const renewed = Promise.all(tabs.map((renew) => renew()));
    await vi.advanceTimersByTimeAsync(60_000);

    await expect(renewed).resolves.toHaveLength(4);
    expect(sessionsEnded).toBe(false);
  });

  it("does not send a refused renewal again without the lock", async () => {
    browserWith(lockManager());
    const renew = await tab();
    const { api } = await import("@/lib/api");
    const adapter = vi.fn(server);
    api.defaults.adapter = adapter;
    sessionsEnded = true;

    await expect(renew()).rejects.toThrow();

    expect(adapter).toHaveBeenCalledTimes(1);
  });

  it("renews without a lock where the browser offers none", async () => {
    const renew = await tab();

    await expect(renew()).resolves.toBe("token-2");
  });
});

describe("a renewal whose user changes meanwhile", () => {
  const ADA = "ada";
  const tokenFor = (sub: string) => `h.${btoa(JSON.stringify({ sub }))}.s`;

  /** A tab where Ada's request got a 401, with the lock held elsewhere. */
  async function waitingTab() {
    const locks = lockManager();
    let release = () => {};
    void locks.request("", {}, () => new Promise<void>((done) => (release = done)));
    browserWith(locks);
    vi.resetModules();
    const { api } = await import("@/lib/api");
    const { useAuthStore } = await import("@/stores/authStore");
    const as = (id: string) => {
      useAuthStore.setState({ user: { id } as never, accessToken: tokenFor(id) });
    };
    const sent: string[] = [];
    api.defaults.adapter = async (config) => {
      sent.push(config.url ?? "");
      if (config.url === "/auth/refresh") {
        // The browser's cookie is the other person's by now.
        return { status: 200, statusText: "OK", headers: {}, config, data: { access_token: tokenFor("bob") } };
      }
      throw Object.assign(new Error("401"), {
        isAxiosError: true,
        config,
        response: { status: 401, statusText: "", headers: {}, config, data: {} },
      });
    };
    as(ADA);
    const expired = vi.fn();
    window.addEventListener("auth:expired", expired);
    return { api, as, sent, expired, release: () => release(), useAuthStore };
  }

  const settle = () => new Promise((resolve) => setTimeout(resolve, 10));

  it.each(["signed out", "signed in as somebody else"])(
    "sends nothing more once the tab is %s",
    async (change) => {
      const t = await waitingTab();
      const request = t.api.post("/v1/things", {}).catch((e: unknown) => e);
      await settle();
      if (change === "signed out") t.useAuthStore.getState().reset();
      else t.as("bob");
      const after = t.useAuthStore.getState().user;
      t.release();

      expect(await request).toBeInstanceOf(Error);
      window.removeEventListener("auth:expired", t.expired);
      expect(t.sent).toEqual(["/v1/things"]);
      expect(t.useAuthStore.getState().user).toEqual(after);
      expect(t.expired).not.toHaveBeenCalled();
    },
  );

  it("drops a renewal answered after the tab signed out", async () => {
    const t = await waitingTab();
    const adapter = t.api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<never>;
    t.api.defaults.adapter = (config) => {
      if (config.url === "/auth/refresh") t.useAuthStore.getState().reset();
      return adapter(config);
    };
    const request = t.api.post("/v1/things", {}).catch((e: unknown) => e);
    await settle();
    t.release();

    expect(await request).toBeInstanceOf(Error);
    window.removeEventListener("auth:expired", t.expired);
    expect(t.sent).toEqual(["/v1/things", "/auth/refresh"]);
    expect(t.useAuthStore.getState().accessToken).toBeNull();
    expect(t.expired).not.toHaveBeenCalled();
  });

  it("does not repeat a request as another user when its 401 came late", async () => {
    const t = await waitingTab();
    const adapter = t.api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<never>;
    t.api.defaults.adapter = (config) => {
      if (config.url === "/v1/things") t.useAuthStore.getState().reset();
      return adapter(config);
    };
    const request = t.api.post("/v1/things", {}).catch((e: unknown) => e);
    await settle();
    t.release();

    expect(await request).toBeInstanceOf(Error);
    window.removeEventListener("auth:expired", t.expired);
    expect(t.sent.filter((url) => url === "/v1/things")).toHaveLength(1);
  });
});
