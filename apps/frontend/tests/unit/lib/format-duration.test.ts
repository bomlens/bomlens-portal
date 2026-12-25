import { describe, expect, it } from "vitest";
import { formatElapsed, formatSeconds } from "@/lib/format-duration";

describe("format-duration", () => {
  it("keeps the English short units", () => {
    expect(formatSeconds(0, "en")).toBe("0s");
    expect(formatSeconds(125, "en")).toBe("125s");
    expect(formatElapsed(45, "en")).toBe("45s");
    expect(formatElapsed(90, "en")).toBe("1m 30s");
  });

  it("rolls minutes up into hours from an hour on", () => {
    expect(formatElapsed(3599, "en")).toBe("59m 59s");
    expect(formatElapsed(3600, "en")).toBe("1h 0m");
    expect(formatElapsed(18_000 + 300, "en")).toBe("5h 5m");
    expect(formatElapsed(18_000, "ko")).toBe("5시간 0분");
  });

  it("uses Korean units for ko", () => {
    expect(formatSeconds(0, "ko")).toBe("0초");
    expect(formatElapsed(45, "ko")).toBe("45초");
    expect(formatElapsed(90, "ko")).toBe("1분 30초");
  });
});
