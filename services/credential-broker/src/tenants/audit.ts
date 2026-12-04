import type { Context } from "hono";
import type { Worker } from "../http";
import { defaultTenant } from "./identity";
import type { Tenant } from "./tenant";

export type AuditAction = "grant.issued" | "grant.renewed" | "grant.revoked" | "canary.tripped";

export interface AuditEvent {
  action: AuditAction;
  /** The grant owner that acted, such as `trusted:<issuer hash>:user:<id>`; null for a canary. */
  owner: string | null;
  /** A grant or canary id. */
  target: string;
  detail: Record<string, string | number | boolean | null>;
  at: string;
}

/**
 * The hosted control plane's RPC entrypoint that keeps each org's audit log. It takes a list so
 * the contract allows batching later; today the broker always sends one event per call.
 */
export interface AuditEventService {
  record(request: { tenant: string; events: AuditEvent[] }): Promise<void>;
}

export interface AuditBindings {
  /** Present only on a hosted broker bound to the control plane. */
  AUDIT_EVENTS?: AuditEventService;
}

/**
 * Report a hosted tenant's grant or canary event to the control plane after the response.
 * A self-hosted broker has no binding and records nothing here. A failed report never changes the
 * caller's response, so a canary still looks like an ordinary grant.
 */
export function reportAudit<E extends Worker>(
  context: Context<E>,
  tenant: Tenant,
  event: Omit<AuditEvent, "at">,
): void {
  const service = context.env.AUDIT_EVENTS;

  if (!service || tenant.id === defaultTenant) return;

  const events = [{ ...event, at: new Date().toISOString() }];

  // Through a promise, so a synchronous throw from the binding is caught like a rejection.
  context.executionCtx.waitUntil(
    Promise.resolve()
      .then(() => service.record({ tenant: tenant.id, events }))
      .catch(() => {
        console.error(JSON.stringify({ event: "audit_report_failed", action: event.action }));
      }),
  );
}
