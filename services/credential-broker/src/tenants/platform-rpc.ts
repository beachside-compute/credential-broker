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

/** The hosted control plane's private interface to tenant lifecycle. There is no HTTP equivalent. */
export class PlatformControl extends WorkerEntrypoint<Env> {
  provision(request: z.input<typeof idInput>) {
    return provisionTenant(this.env, actor, request);
  }

  list(request: z.input<typeof pageInput> = {}) {
    return listTenants(this.env, request);
  }

  inspect(request: z.input<typeof idInput>) {
    return inspectTenant(this.env, request);
  }

  setStatus(request: z.input<typeof stateInput>) {
    return setTenantStatus(this.env, actor, request);
  }

  setQuota(request: z.input<typeof quotaInput>) {
    return setTenantQuota(this.env, actor, request);
  }

  rotateRoleKey(request: z.input<typeof roleInput>) {
    return rotateTenantRoleKey(this.env, actor, request);
  }

  rewrap(request: z.input<typeof idInput>) {
    return rewrapTenantKeys(this.env, actor, request);
  }

  rotateDataKey(request: KeyRotationRequest) {
    return rotateTenantDataKey(this.env, actor, request);
  }

  erase(request: z.input<typeof idInput>) {
    return eraseTenant(this.env, actor, request);
  }

  auditLog(request: z.input<typeof auditInput> = {}) {
    return platformAuditLog(this.env, request);
  }
}
