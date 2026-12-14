import { describe, expect, it } from "vitest";

import { isTenantId, tenantIdField } from "@/shared/lib/tenant-id";

describe("tenant-id", () => {
  it("accepts docker demo tenant", () => {
    expect(isTenantId("00000000-0000-0000-0000-000000000001")).toBe(true);
  });

  it("rejects non-uuid shape", () => {
    expect(isTenantId("not-a-uuid")).toBe(false);
  });

  it("tenantIdField parses trimmed dev tenant", () => {
    const r = tenantIdField.safeParse("  00000000-0000-0000-0000-000000000001  ");
    expect(r.success).toBe(true);
    if (r.success) expect(r.data).toBe("00000000-0000-0000-0000-000000000001");
  });
});
