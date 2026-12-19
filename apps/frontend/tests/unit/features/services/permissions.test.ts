import { describe, expect, it } from "vitest";

import { canManageService } from "@/features/services/permissions";
import type { AuthUser } from "@/stores/authStore";

const user = (role: string, teamId = "g1", isSuperuser = false) =>
  ({ isSuperuser, teams: [{ id: teamId, name: "G", role }] }) as AuthUser;

describe("canManageService", () => {
  it("takes a super admin and a Team Admin of the owner or a parent group", () => {
    expect(canManageService(user("developer", "x", true), "g1", [])).toBe(true);
    expect(canManageService(user("group_admin"), "g1", [])).toBe(true);
    expect(canManageService(user("group_admin", "parent"), "g1", ["parent"])).toBe(true);
  });

  it("lets the nearest direct membership decide", () => {
    const both = (near: string, far: string) =>
      ({
        isSuperuser: false,
        teams: [
          { id: "near", name: "N", role: near },
          { id: "root", name: "R", role: far },
        ],
      }) as AuthUser;
    // Ancestors come root first, so "near" is the closer parent.
    const chain = ["root", "near"];
    expect(canManageService(both("developer", "group_admin"), "g1", chain)).toBe(false);
    expect(canManageService(both("group_admin", "developer"), "g1", chain)).toBe(true);
    expect(canManageService(both("group_admin", "group_admin"), "near", ["root"])).toBe(true);
    expect(canManageService(both("developer", "group_admin"), "near", ["root"])).toBe(false);
  });

  it("refuses everyone else", () => {
    expect(canManageService(user("developer"), "g1", [])).toBe(false);
    expect(canManageService(user("viewer"), "g1", [])).toBe(false);
    expect(canManageService(user("group_admin", "other"), "g1", ["parent"])).toBe(false);
    expect(canManageService(null, "g1", [])).toBe(false);
  });
});
