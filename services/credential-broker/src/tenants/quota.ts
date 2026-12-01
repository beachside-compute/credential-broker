import { z } from "zod";
import { maxActiveGrants } from "../registry/shared";

/** Ceilings the platform sets for a hosted tenant. Tenant admins cannot change them. */
export const tenantQuota = z.strictObject({
  activeGrants: z.int().min(1).max(maxActiveGrants).optional(),
  requestsPerMinute: z.int().min(1).max(1_000_000).optional(),
});

export type TenantQuota = z.infer<typeof tenantQuota>;
