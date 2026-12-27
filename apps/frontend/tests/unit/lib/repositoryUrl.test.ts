// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { describe, expect, it } from "vitest";

import { repositoryServer } from "@/lib/repositoryUrl";

// The pairs of `tests/unit/test_git_url_server.py` in the backend.
describe("repositoryServer", () => {
  it.each([
    ["https://git.example.com/a/b", "https://GIT.example.com:443/c"],
    ["https://user:tok@git.example.com/a", "https://***@git.example.com/a"],
    ["http://git.example.com/a", "http://git.example.com:80/a"],
    ["git@git.example.com:a/b", "ssh://git@git.example.com/a/b"],
    ["git+ssh://git@git.example.com/a", "ssh://other@git.example.com:22/a"],
    ["git://git.example.com/a", "git://git.example.com:9418/a"],
    ["https://[2001:db8::1]/a", "https://[2001:DB8::1]:443/a"],
    [null, "  "],
  ])("reads %s and %s as one server", (one, other) => {
    expect(repositoryServer(one)).toBe(repositoryServer(other));
  });

  it.each([
    ["https://git.example.com/a", "http://git.example.com/a"],
    ["https://git.example.com/a", "https://git.example.com:8443/a"],
    ["https://git.example.com/a", "https://git.example.com:0/a"],
    ["https://git.example.com/a", "https://git.example.com.evil.test/a"],
    ["https://git.example.com/a", "https://git.example.com@evil.test/a"],
    ["https://git.example.com/a", "https://evil.test#@git.example.com/a"],
    ["https://git.example.com/a", "https://evil.test?@git.example.com/a"],
    ["https://git.example.com/a", "ssh://git@git.example.com/a"],
    ["https://git.example.com/a", null],
    ["https://git.example.com:x/a", "https://git.example.com:y/a"],
    ["not an address", "another"],
  ])("reads %s and %s as two", (one, other) => {
    expect(repositoryServer(one)).not.toBe(repositoryServer(other));
  });
});
