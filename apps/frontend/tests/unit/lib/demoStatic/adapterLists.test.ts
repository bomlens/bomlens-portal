/**
 * The static demo adapter's list requests and date shift: a list query with
 * no file of its own is answered from the list's full capture, a query the
 * engine cannot answer is a reported gap, and JSON answers move their dates
 * by the time since the capture recorded in manifest.json.
 */
import axios, { AxiosError, type AxiosInstance } from "axios";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  createStaticDemoAdapter,
  type StoredResponse,
} from "@/lib/demoStatic/adapter";
import { canonicalRequestKey, requestKeyHash } from "@/lib/demoStatic/key";
import { fullListRequest } from "@/lib/demoStatic/lists/index";
import { STATIC_DEMO_ROLE_STORAGE_KEY } from "@/lib/staticDemo";

const DATA = "/data";
const CAPTURED_AT = "2026-12-10T00:00:00Z";
const NOW = Date.parse(CAPTURED_AT) + 2 * 86_400_000;
const JSON_HEADERS = { "content-type": "application/json" };

function scan(id: string, status: string, created: string) {
  return { id, status, created_at: created, project_name: "p" };
}

const SCANS = [
  scan("s1", "succeeded", "2026-12-01T00:00:00Z"),
  scan("s2", "failed", "2026-12-03T00:00:00Z"),
  scan("s3", "succeeded", "2026-12-02T00:00:00Z"),
];

type Files = Record<string, StoredResponse>;

async function filesFetch(roleFiles: Files, manifest: unknown) {
  const files = new Map<string, string>();
  for (const [request, stored] of Object.entries(roleFiles)) {
    const url = `${DATA}/explore/${await requestKeyHash(canonicalRequestKey("GET", request))}.json`;
    files.set(url, JSON.stringify(stored));
  }
  if (manifest !== null)
    files.set(`${DATA}/manifest.json`, JSON.stringify(manifest));
  return vi.fn(async (input: RequestInfo | URL) => {
    const body = files.get(String(input));
    return body === undefined
      ? new Response("missing", { status: 404 })
      : new Response(body, { status: 200, headers: JSON_HEADERS });
  });
}

const BASE: Files = {
  "/auth/me": { status: 200, headers: JSON_HEADERS, body: { id: "u-explore" } },
  [fullListRequest("/v1/scans")]: {
    status: 200,
    headers: JSON_HEADERS,
    body: { items: SCANS, total: 3, page: 1, size: 100 },
  },
  "/v1/scans?page=1&size=20": {
    status: 200,
    headers: JSON_HEADERS,
    body: { items: [SCANS[1]], total: 99, page: 1, size: 20 },
  },
  [fullListRequest("/v1/admin/users")]: {
    status: 404,
    headers: { "content-type": "application/problem+json" },
    body: { title: "Not Found", status: 404 },
  },
  "/v1/projects/p1/sbom?format=spdx-json": {
    status: 200,
    headers: {
      ...JSON_HEADERS,
      "content-disposition": "attachment; filename=sbom.json",
    },
    body: { created_at: "2026-12-01T00:00:00Z" },
  },
};

let client: AxiosInstance;
let reportMissing: ReturnType<typeof vi.fn<(key: string) => void>>;
let fetched: Awaited<ReturnType<typeof filesFetch>>;

async function setup(
  files: Files = BASE,
  manifest: unknown = { captured_at: CAPTURED_AT },
) {
  const storage = new Map<string, string>([
    [STATIC_DEMO_ROLE_STORAGE_KEY, "explore"],
  ]);
  reportMissing = vi.fn<(key: string) => void>();
  fetched = await filesFetch(files, manifest);
  client = axios.create({
    baseURL: "http://localhost:8000",
    adapter: createStaticDemoAdapter({
      dataBase: DATA,
      fetchImpl: fetched as unknown as typeof fetch,
      storage: {
        getItem: (k: string) => storage.get(k) ?? null,
        setItem: (k: string, v: string) => void storage.set(k, v),
        removeItem: (k: string) => void storage.delete(k),
      } as Storage,
      reportMissing,
      now: () => NOW,
    }),
  });
}

describe("static demo adapter: lists", () => {
  beforeEach(async () => {
    await setup();
  });

  it("answers a list query it has no file for from the full list", async () => {
    const res = await client.get("/v1/scans", {
      params: { status: "succeeded", page: 1, size: 1 },
    });
    expect(res.status).toBe(200);
    expect(res.data).toMatchObject({ total: 2, page: 1, size: 1 });
    expect(res.data.items.map((s: { id: string }) => s.id)).toEqual(["s3"]);
    expect(reportMissing).not.toHaveBeenCalled();
  });

  it("answers the finding drawer's read of one finding's waiting request from the full list", async () => {
    // The exact request the walk of the captured bundle reported as stored nowhere.
    const project = "3b14ed4d-dddb-4809-adfe-5f6d2d483b42";
    const finding = "8792011e-df4a-4f66-b87e-6a7ae49f44d6";
    const waiting = {
      id: "e1",
      scope_kind: "finding",
      status: "requested",
      security_finding_id: finding,
      requested_at: "2026-12-01T00:00:00Z",
    };
    await setup({
      ...BASE,
      [fullListRequest(`/v1/projects/${project}/finding-exceptions`)]: {
        status: 200,
        headers: JSON_HEADERS,
        body: { items: [waiting], next_cursor: null },
      },
    });
    const url = `/v1/projects/${project}/finding-exceptions`;
    const mine = await client.get(url, {
      params: { limit: 50, security_finding_id: finding, status: "requested" },
    });
    expect(mine.status).toBe(200);
    expect(mine.data.items.map((r: { id: string }) => r.id)).toEqual(["e1"]);
    const other = await client.get(url, {
      params: {
        limit: 50,
        security_finding_id: "13ad1a4c-96ce-4087-8d36-517efa60765d",
        status: "requested",
      },
    });
    expect(other.data.items).toEqual([]);
    expect(reportMissing).not.toHaveBeenCalled();
    // No file is asked for: a missing one is a 404 in the browser console.
    const asked = fetched.mock.calls.map((call) => String(call[0]));
    const own = await requestKeyHash(
      canonicalRequestKey(
        "GET",
        `${url}?limit=50&security_finding_id=${finding}&status=requested`,
      ),
    );
    expect(asked.some((u) => u.includes(own))).toBe(false);
    // The full list is what it reads.
    const full = await requestKeyHash(canonicalRequestKey("GET", fullListRequest(url)));
    expect(asked.some((u) => u.includes(full))).toBe(true);
  });

  it("prefers the stored answer for a query the capture asked the server", async () => {
    const res = await client.get("/v1/scans?page=1&size=20");
    expect(res.data.total).toBe(99);
  });

  it("reports a list query the engine cannot answer as a gap", async () => {
    const err = await client
      .get("/v1/scans?page=1&size=20&sort=name")
      .catch((e: unknown) => e);
    expect((err as AxiosError).response?.status).toBe(404);
    expect(reportMissing).toHaveBeenCalledWith(
      "GET /v1/scans?page=1&size=20&sort=name",
    );
  });

  it("answers a refused audit query with the server's 422", async () => {
    await setup({
      ...BASE,
      [fullListRequest("/v1/admin/audit")]: {
        status: 200,
        headers: JSON_HEADERS,
        body: { items: [], total: 0, page: 1, page_size: 200 },
      },
    });
    const res = await client.get("/v1/admin/audit?target_id=x", {
      validateStatus: () => true,
    });
    expect(res.status).toBe(422);
    expect(res.headers["content-type"]).toBe("application/problem+json");
    expect(res.data).toMatchObject({
      status: 422,
      errors: [{ loc: ["query", "target_id"] }],
    });
    expect(reportMissing).not.toHaveBeenCalled();
  });

  it("refuses every query on a list the role was refused", async () => {
    const err = await client
      .get("/v1/admin/users?page=2&page_size=10")
      .catch((e: unknown) => e);
    expect((err as AxiosError).response?.status).toBe(404);
    expect(reportMissing).not.toHaveBeenCalled();
  });

  it("reports a list whose full list was not captured", async () => {
    const err = await client
      .get("/v1/approvals?page=1&page_size=10")
      .catch((e: unknown) => e);
    expect((err as AxiosError).response?.status).toBe(404);
    expect(reportMissing).toHaveBeenCalledWith(
      "GET /v1/approvals?page=1&page_size=10",
    );
  });

  it("answers a priority findings query from the full list without asking for its file", async () => {
    const path = "/v1/projects/p1/findings";
    await setup({
      ...BASE,
      [fullListRequest(path)]: {
        status: 200,
        headers: JSON_HEADERS,
        body: {
          items: [
            { id: "f1", check_type: "sast", severity: "low", status: "new", pr_only: false },
            { id: "f2", check_type: "sast", severity: "critical", status: "new", pr_only: false },
          ],
          next_cursor: null,
        },
      },
    });
    const request = `${path}?status=new&sort=priority&limit=100`;
    const res = await client.get(request);
    expect(res.data.items.map((f: { id: string }) => f.id)).toEqual(["f2", "f1"]);
    const own = await requestKeyHash(canonicalRequestKey("GET", request));
    const urls = fetched.mock.calls.map(([input]) => String(input));
    expect(urls.some((url) => url.includes(own))).toBe(false);
    expect(reportMissing).not.toHaveBeenCalled();
  });

  it("moves system dates forward by the time since the capture", async () => {
    const res = await client.get("/v1/scans?page=1&size=20");
    expect(res.data.items[0].created_at).toBe("2026-12-05T00:00:00Z");
    const listed = await client.get("/v1/scans?page=1&size=5");
    expect(listed.data.items[0].created_at).toBe("2026-12-05T00:00:00Z");
  });

  it("leaves downloads as captured", async () => {
    const res = await client.get("/v1/projects/p1/sbom?format=spdx-json");
    expect(res.data.created_at).toBe("2026-12-01T00:00:00Z");
  });

  it("serves a bundle without a manifest unshifted", async () => {
    await setup(BASE, null);
    const res = await client.get("/v1/scans?page=1&size=20");
    expect(res.data.items[0].created_at).toBe("2026-12-03T00:00:00Z");
  });

  it("treats an unreadable manifest as no manifest", async () => {
    await setup(BASE, "not an object");
    const res = await client.get("/v1/scans?page=1&size=20");
    expect(res.data.items[0].created_at).toBe("2026-12-03T00:00:00Z");
  });
});

describe("static demo adapter: unused accounts", () => {
  it("counts from the capture and moves last activity with the other dates", async () => {
    const user = (id: string, last: string) => ({
      id,
      is_active: true,
      is_superuser: false,
      created_at: "2026-01-01T00:00:00Z",
      last_activity_at: last,
    });
    await setup({
      ...BASE,
      [fullListRequest("/v1/admin/users")]: {
        status: 200,
        headers: JSON_HEADERS,
        body: {
          // 89 days before the capture, 91 days before today.
          items: [
            user("inside", "2026-09-12T00:00:00Z"),
            user("outside", "2026-09-01T00:00:00Z"),
          ],
          total: 2,
          page: 1,
          page_size: 50,
        },
      },
    });
    const res = await client.get("/v1/admin/users", {
      params: { activity: "unused", unused_days: 90, page: 1, page_size: 50 },
    });
    expect(res.data.items).toHaveLength(1);
    expect(res.data.items[0]).toMatchObject({
      id: "outside",
      // Two days have passed since the capture.
      last_activity_at: "2026-09-03T00:00:00Z",
    });
    expect(reportMissing).not.toHaveBeenCalled();
  });
});
