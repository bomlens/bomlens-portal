import { describe, expect, it } from "vitest";

import { serviceErrorMessage, serviceErrorToken } from "@/features/services/errors";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

function problem(status: number, type: string) {
  return new ProblemError("x", {
    status,
    title: "x",
    detail: "English server text",
    problem: { type, title: "x", status, detail: "English server text" },
  });
}

const slug = (name: string) => `https://docs.trustedoss.io/errors/${name}`;

describe("service write refusals", () => {
  it.each([
    [409, slug("service-name-taken"), "create", "name_taken"],
    [409, slug("service-project-already-linked"), "link", "already_linked"],
    [409, slug("service-project-archived"), "link", "project_archived"],
    [409, slug("service-owner-move-leaves-link"), "update", "move_leaves_link"],
    [403, "about:blank", "update", "forbidden"],
    [404, "about:blank", "create", "group_not_found"],
    [404, "about:blank", "link", "project_not_found"],
    [404, "about:blank", "unlink", "not_found"],
  ] as const)("%s %s on %s reads as %s", (status, type, call, token) => {
    expect(serviceErrorToken(problem(status, type), call)).toBe(token);
  });

  it.each([
    [422, "attribute_change_alone", "attribute_change_alone"],
    [409, "already_open", "request_already_open"],
    [409, "change_requests_disabled", "change_requests_disabled"],
    [409, "service_tier_lowered", "service_tier_lowered"],
  ] as const)("an update refused with %s %s reads as %s", (status, reason, token) => {
    const error = new ProblemError("x", {
      status,
      title: "x",
      detail: "English server text",
      problem: { type: "about:blank", title: "x", status, detail: "x", reason },
    });
    expect(serviceErrorToken(error, "update")).toBe(token);
    expect(serviceErrorToken(error, "link")).toBe(token);
    expect(serviceErrorToken(error, "unlink")).toBe(token);
    expect(serviceErrorMessage(error, i18n.t.bind(i18n), "update")).not.toContain("English");
  });

  it("speaks the reader's language instead of the server's English", async () => {
    await i18n.changeLanguage("ko");
    try {
      const text = serviceErrorMessage(
        problem(409, slug("service-name-taken")),
        i18n.t.bind(i18n),
        "create",
      );
      expect(text).toContain("같은 이름");
      expect(text).not.toContain("English");
    } finally {
      await i18n.changeLanguage("en");
    }
  });
});
