/**
 * `Retry-After` of a 429 or 503 reaches the error object, through the real
 * axios instance and its response interceptor. Only the transport adapter is
 * stubbed, and the error is built the way axios' own `settle` builds it.
 */
import {
  AxiosError,
  AxiosHeaders,
  type AxiosAdapter,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from "axios";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { api } from "@/lib/api";
import { parseRetryAfter, ProblemError } from "@/lib/problem";
import { useAuthStore } from "@/stores/authStore";

function respondWith(
  status: number,
  headers: Record<string, string>,
): AxiosAdapter {
  return async (config: InternalAxiosRequestConfig) => {
    const response: AxiosResponse = {
      data: { type: "about:blank", title: "Refused", status, detail: "wait" },
      status,
      statusText: "Refused",
      headers: new AxiosHeaders(headers),
      config,
      request: {},
    };
    throw new AxiosError(
      `Request failed with status code ${status}`,
      AxiosError.ERR_BAD_REQUEST,
      config,
      {},
      response,
    );
  };
}

async function failure(): Promise<ProblemError> {
  try {
    await api.get("/v1/anything");
  } catch (err) {
    expect(err).toBeInstanceOf(ProblemError);
    return err as ProblemError;
  }
  throw new Error("expected the request to fail");
}

const originalAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: null,
    accessToken: "token",
    status: "authenticated",
    isAuthenticated: true,
  });
});

afterEach(() => {
  api.defaults.adapter = originalAdapter;
});

describe("Retry-After on the error object", () => {
  it.each([429, 503])("carries the seconds of a %i", async (status) => {
    api.defaults.adapter = respondWith(status, { "Retry-After": "7" });
    expect((await failure()).retryAfterSeconds).toBe(7);
  });

  it("reads an HTTP date as seconds from now", async () => {
    const at = new Date(Date.now() + 30_000).toUTCString();
    api.defaults.adapter = respondWith(503, { "Retry-After": at });
    const seconds = (await failure()).retryAfterSeconds;
    expect(seconds).toBeGreaterThanOrEqual(28);
    expect(seconds).toBeLessThanOrEqual(31);
  });

  it("is null without the header, and for a status where waiting is no remedy", async () => {
    api.defaults.adapter = respondWith(503, {});
    expect((await failure()).retryAfterSeconds).toBeNull();
    api.defaults.adapter = respondWith(409, { "Retry-After": "7" });
    expect((await failure()).retryAfterSeconds).toBeNull();
  });
});

describe("parseRetryAfter", () => {
  it.each([
    ["5", 5],
    [" 12 ", 12],
    ["0", 0],
    ["", null],
    ["soon", null],
    ["-3", null],
    [undefined, null],
  ])("%j -> %j", (value, expected) => {
    expect(parseRetryAfter(value)).toBe(expected);
  });

  it("turns a date in the past into 0", () => {
    expect(parseRetryAfter("Wed, 21 Oct 2015 07:28:00 GMT")).toBe(0);
  });
});
