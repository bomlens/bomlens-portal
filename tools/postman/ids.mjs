// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Ids for the Postman collection, computed from what each entry is.
 *
 * The converter numbers entries in the order it meets them, so one added
 * operation renumbered every entry after it and two API changes always
 * conflicted in the committed file.
 */
import { createHash } from "node:crypto";

// The collection's own id stays what published copies already carry: Postman
// uses it to offer an update rather than a second collection.
export const COLLECTION_ID = "a00087fb-f747-4cb8-adfe-747d23673f27";

function idOf(parts) {
  const hex = createHash("sha256").update(JSON.stringify(parts)).digest("hex");
  const variant = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  return (
    `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-` +
    `${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
  );
}

/** Set every folder, request and response id; throws if two would be equal. */
export function assignIds(collection) {
  const seen = new Map();
  const assign = (entry, parts) => {
    const id = idOf(parts);
    const label = parts.join(" ");
    if (seen.has(id)) {
      throw new Error(`Postman collection: two entries have the id of "${label}"`);
    }
    seen.set(id, label);
    entry.id = id;
  };
  const visit = (items, folders) => {
    for (const entry of items) {
      if (entry.item) {
        const path = [...folders, entry.name];
        assign(entry, ["folder", ...path]);
        visit(entry.item, path);
        continue;
      }
      const { method, url } = entry.request;
      const request = [...folders, method, "/" + (url.path ?? []).join("/")];
      assign(entry, ["request", ...request]);
      for (const response of entry.response ?? []) {
        assign(response, ["response", ...request, String(response.code), response.name]);
      }
    }
  };
  visit(collection.item, []);
  collection.info._postman_id = COLLECTION_ID;
  return collection;
}
