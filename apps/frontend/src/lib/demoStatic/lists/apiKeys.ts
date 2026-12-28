// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The API key list (api_key_service.list_api_keys): newest first, without
 * revoked keys, and with `unused_days` only the keys neither revoked nor expired that were
 * last used (or, never used, issued) longer ago than that. The full list is
 * already in the server's order, so filtering keeps it.
 */
import { unusedCutoff } from "@/lib/demoStatic/lists/admin";
import {
  instant,
  intParam,
  onlyParams,
  type Query,
  type Row,
} from "@/lib/demoStatic/lists/core";
import type {
  ListContext,
  ListHandler,
} from "@/lib/demoStatic/lists/types";

function keys(full: Row, query: Query, ctx: ListContext): Row {
  onlyParams(query, ["page", "page_size", "unused_days"]);
  const page = intParam(query, "page", 1, { min: 1, max: 1_000_000 });
  const pageSize = intParam(query, "page_size", 50, { min: 1, max: 200 });
  let rows = (full.items as Row[]) ?? [];
  if (query.get("unused_days") !== undefined) {
    const cutoff = unusedCutoff(query, ctx);
    const captured = instant(ctx.capturedAt) as number;
    rows = rows.filter((r) => {
      const expires = instant(r.expires_at);
      if (r.revoked_at !== null || (expires !== null && expires <= captured))
        return false;
      const last = instant(r.last_used_at ?? r.created_at);
      return last !== null && last < cutoff;
    });
  }
  return {
    items: rows.slice((page - 1) * pageSize, page * pageSize),
    total: rows.length,
    page,
    page_size: pageSize,
  };
}

export const apiKeys: ListHandler = {
  name: "api-keys",
  answer: (f, q, ctx) => keys(f, q, ctx),
};
