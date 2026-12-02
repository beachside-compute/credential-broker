import { WorkerEntrypoint } from "cloudflare:workers";
import type { z } from "zod";
import type { Env } from "../http";
import {
  auditInput,
  eraseTenant,
  idInput,
  inspectTenant,
  listTenants,
  pageInput,
  PlatformError,
  platformAuditLog,
  provisionTenant,
  quotaInput,
  rewrapTenantKeys,
  rotateTenantRoleKey,
  roleInput,
  stateInput,
  setTenantQuota,
  setTenantStatus,
} from "./platform-operations";
import { rotateTenantDataKey } from "./rotate-data-key";
import type { KeyRotationRequest } from "./rotate-data-key";

const actor = "control-binding";

function tenancy(env: Env): Env {
  // SAFETY: Env declares DIRECTORY, but a single-tenant deployment has no directory binding.
  if (!(env as Partial<Env>).DIRECTORY) throw new PlatformError(503, "tenancy_unconfigured");

  return env;
}

export class PlatformControl extends WorkerEntrypoint<Env> {
  provision(request: z.input<typeof idInput>) {
    return provisionTenant(tenancy(this.env), actor, request);
  }

  list(request: z.input<typeof pageInput> = {}) {
    return listTenants(tenancy(this.env), request);
  }

  inspect(request: z.input<typeof idInput>) {
    return inspectTenant(tenancy(this.env), request);
  }

  setStatus(request: z.input<typeof stateInput>) {
    return setTenantStatus(tenancy(this.env), actor, request);
  }

  setQuota(request: z.input<typeof quotaInput>) {
    return setTenantQuota(tenancy(this.env), actor, request);
  }

  rotateRoleKey(request: z.input<typeof roleInput>) {
    return rotateTenantRoleKey(tenancy(this.env), actor, request);
  }

  rewrap(request: z.input<typeof idInput>) {
    return rewrapTenantKeys(tenancy(this.env), actor, request);
  }

  rotateDataKey(request: KeyRotationRequest) {
    return rotateTenantDataKey(tenancy(this.env), actor, request);
  }

  erase(request: z.input<typeof idInput>) {
    return eraseTenant(tenancy(this.env), actor, request);
  }

  auditLog(request: z.input<typeof auditInput> = {}) {
    return platformAuditLog(tenancy(this.env), request);
  }
}
