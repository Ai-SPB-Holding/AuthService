import { z } from "zod";

/** Accepts dev/sentinel tenant UUIDs (e.g. all-zero prefix) that Zod 4 `.uuid()` rejects. */
const TENANT_ID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isTenantId(value: string): boolean {
  return TENANT_ID_RE.test(value.trim());
}

export const tenantIdField = z
  .string()
  .trim()
  .min(1, "Tenant ID is required")
  .refine(isTenantId, { message: "Enter a valid tenant UUID" });
