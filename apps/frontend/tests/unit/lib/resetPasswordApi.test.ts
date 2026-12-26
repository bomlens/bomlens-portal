/**
 * postResetPassword sends the token in the body and nowhere in the address.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from "axios";
import { afterEach, expect, it } from "vitest";

import { api, postResetPassword } from "@/lib/api";

const original = api.defaults.adapter;
afterEach(() => {
  api.defaults.adapter = original;
});

it("keeps the reset token out of the request address", async () => {
  const seen: InternalAxiosRequestConfig[] = [];
  api.defaults.adapter = async (config): Promise<AxiosResponse> => {
    seen.push(config);
    return { data: null, status: 204, statusText: "", headers: {}, config };
  };

  await postResetPassword("selector.verifier", "correct-horse-battery");

  expect(seen).toHaveLength(1);
  expect(JSON.parse(seen[0]!.data as string)).toEqual({
    token: "selector.verifier",
    new_password: "correct-horse-battery",
  });
  expect(api.getUri(seen[0])).toMatch(/\/auth\/reset-password$/);
  expect(JSON.stringify(seen[0]!.headers)).not.toContain("verifier");
});
