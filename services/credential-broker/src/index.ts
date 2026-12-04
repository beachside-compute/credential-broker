import type { GrantSummary } from "./registry/shared";
import { Hono } from "hono";
import type { Context } from "hono";
import { z } from "zod";
import { grantIdPattern, newGrantToken, tokenHash } from "./grants/tokens";
import { apiVersion, grantLabel, integrationId, maxGrantTtlSeconds } from "./config";
import { resolveCredential } from "./credentials/resolve";
import { githubAppSource } from "./credentials/sources/github-app";
import type { UpstreamCredential } from "./credentials/resolve";
import { failure, upstream, withCompletion } from "./proxy/forward";
import { GrantRegistry, leaseTtlMs } from "./grants/registry";
import { grantView } from "./grants/view";
import { reportAudit } from "./tenants/audit";
import { route, sandboxToken, upstreamRoute } from "./proxy/routes";
import { privateJson, privateNoContent, readJson } from "./http";
import type { Worker } from "./http";
import { adminRoutes } from "./integrations/admin";
import type { IntegrationSelector } from "./integrations/types";
import { finishSpan, grantOrigin, parseTraceparent, startSpan } from "./observability/tracing";
import { alertOnTrip, tripRoleKey } from "./canaries/admin";
import { tripRequest } from "./canaries/alerts";
import type { Tenant } from "./tenants/tenant";
import { resolveTenant } from "./tenants/resolve";
import { defaultTenant } from "./tenants/identity";
import { isBrokerHost } from "./tenants/hosts";

export { PlatformControl } from "./tenants/platform-rpc";

export { TenantDirectory } from "./tenants/directory";

export { GrantRegistry };

const ttlSeconds = z.number().int().min(1).max(maxGrantTtlSeconds);

const issueRequest = z.strictObject({
  integrations: z.array(integrationId).min(1).max(16),
  ttlSeconds,
  label: grantLabel.optional(),
});

const renewRequest = z.strictObject({ ttlSeconds });

/**
 * Trace an authenticated request. Callers only reach this after authentication, so a trace parent
 * from an unauthenticated request is never honoured.
 */
async function traced(
  context: Context<Worker>,
  tenant: Tenant,
  operation: "grant.list" | "grant.renew" | "status",
  work: () => Promise<Response>,
): Promise<Response> {
  const span = startSpan(
    context.env,
    tenant.id,
    (task) => context.executionCtx.waitUntil(task),
    operation,
    parseTraceparent(context.req.header("traceparent") ?? null),
  );

  let status = 503;

  try {
    const response = await work();
    status = response.status;

    return response;
  } finally {
    finishSpan(span, status);
  }
}

function grantDetail(grant: GrantSummary) {
  return {
    label: grant.label,
    integrations: grant.integrations.join(","),
    expiresAt: new Date(grant.expiresAt).toISOString(),
  };
}

const app = new Hono<Worker>();

app.onError((error) =>
  error.message === "tenant_key_changed"
    ? failure(409, "tenant_key_changed")
    : failure(503, "broker_unavailable"),
);

app.route("/v1/admin", adminRoutes);

// The retired platform HTTP API; without this, `/v1/platform/info/refs` would reach the Git proxy.
app.all("/v1/platform/*", () => failure(404, "unsupported_route"));

app.all("/v1/platform", () => failure(404, "unsupported_route"));

app.post("/v1/grants", async (context) => {
  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "orchestrator_authentication_required");

  const request = context.req.raw;
  const principal = await tenant.orchestrator(request);

  if (!principal) {
    await tripRoleKey(context, tenant, "issuer-auth");

    return failure(401, "orchestrator_authentication_required");
  }

  await tenant.keyring();

  const parent = parseTraceparent(request.headers.get("traceparent"));

  const span = startSpan(
    context.env,
    tenant.id,
    (work) => context.executionCtx.waitUntil(work),
    "grant.create",
    parent,
  );

  let status = 503;

  try {
    const input = issueRequest.safeParse(await readJson(request, 4_096));

    if (
      !input.success ||
      new Set(input.data.integrations).size !== input.data.integrations.length
    ) {
      status = 400;

      return failure(status, "invalid_grant_request");
    }

    const { integrations, ttlSeconds, label } = input.data;

    const token = newGrantToken();
    const id = crypto.randomUUID();
    const expiresAt = Date.now() + ttlSeconds * 1_000;

    const result = await tenant.store.create(
      {
        id,
        hash: await tokenHash(token),
        owner: principal.owner,
        integrations,
        expiresAt,
        label,
        traceparent: grantOrigin(span, parent),
      },
      principal,
    );

    if (result.status === "forbidden") {
      status = 403;

      return failure(status, "integration_forbidden", false, {
        reason: result.reason,
        integrations: result.integrations,
      });
    }

    if (result.status === "ambiguous_github") {
      status = 400;

      return failure(status, "multiple_github_integrations");
    }

    if (result.status === "limit") {
      status = 429;

      return failure(status, "grant_limit");
    }

    status = 201;

    reportAudit(context, tenant, {
      action: "grant.issued",
      owner: principal.owner,
      target: id,
      detail: {
        label: label ?? null,
        integrations: integrations.join(","),
        expiresAt: new Date(expiresAt).toISOString(),
      },
    });

    return privateJson(
      {
        id,
        token,
        expiresAt: new Date(expiresAt).toISOString(),
        integrations,
        kinds: result.kinds,
      },
      status,
    );
  } finally {
    finishSpan(span, status);
  }
});

app.get("/v1/status", async (context) => {
  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "authentication_required");

  const request = context.req.raw;
  const limits = { maxGrantTtlSeconds };

  await tenant.config();

  if (await tenant.administrator(request)) {
    await tenant.keyring();

    return traced(context, tenant, "status", async () =>
      privateJson({
        apiVersion,
        role: "admin",
        limits,
        counts: await tenant.store.counts(),
      }),
    );
  }

  const principal = await tenant.orchestrator(request);

  if (!principal) {
    await tripRoleKey(context, tenant, "issuer-auth");

    return failure(401, "authentication_required");
  }

  return traced(context, tenant, "status", async () =>
    privateJson({
      apiVersion,
      role: principal.kind === "github" ? "github-actions" : "issuer",
      limits,
    }),
  );
});

app.get("/v1/grants", async (context) => {
  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "orchestrator_authentication_required");

  const principal = await tenant.orchestrator(context.req.raw);

  if (!principal) {
    await tripRoleKey(context, tenant, "issuer-auth");

    return failure(401, "orchestrator_authentication_required");
  }

  return traced(context, tenant, "grant.list", async () => {
    const grants = await tenant.store.listGrants(principal);

    return privateJson({ grants: grants.map((grant) => grantView(grant, false)) });
  });
});

app.post("/v1/grants/:id/renew", async (context) => {
  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "orchestrator_authentication_required");

  const request = context.req.raw;
  const principal = await tenant.orchestrator(request);

  if (!principal) {
    await tripRoleKey(context, tenant, "issuer-auth");

    return failure(401, "orchestrator_authentication_required");
  }

  return traced(context, tenant, "grant.renew", async () => {
    const id = context.req.param("id");
    const input = renewRequest.safeParse(await readJson(request, 1_024));

    if (!grantIdPattern.test(id) || !input.success) return failure(400, "invalid_grant_request");

    const result = await tenant.store.renew(
      id,
      principal,
      Date.now() + input.data.ttlSeconds * 1_000,
      tripRequest(request, "renew"),
    );

    if (result.status === "not_found") {
      alertOnTrip(context, tenant, result.trip);

      return failure(404, "grant_not_found");
    }

    if (result.status === "limit") return failure(429, "grant_limit");

    reportAudit(context, tenant, {
      action: "grant.renewed",
      owner: principal.owner,
      target: id,
      detail: grantDetail(result.grant),
    });

    return privateJson(grantView(result.grant, false));
  });
});

app.delete("/v1/grants/:id", async (context) => {
  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "orchestrator_authentication_required");

  const principal = await tenant.orchestrator(context.req.raw);

  if (!principal) {
    await tripRoleKey(context, tenant, "issuer-auth");

    return failure(401, "orchestrator_authentication_required");
  }

  await tenant.keyring();

  const parent = parseTraceparent(context.req.header("traceparent") ?? null);

  const span = startSpan(
    context.env,
    tenant.id,
    (work) => context.executionCtx.waitUntil(work),
    "grant.revoke",
    parent,
  );

  let status = 503;

  try {
    const id = context.req.param("id");

    if (!grantIdPattern.test(id)) {
      status = 400;

      return failure(status, "invalid_grant_id");
    }

    const { revoked, trip } = await tenant.store.revoke(
      id,
      principal,
      tripRequest(context.req.raw, "revoke"),
    );

    alertOnTrip(context, tenant, trip);

    // An expired grant still waiting for cleanup gave no access, so removing it is not a revocation.
    if (revoked && revoked.expiresAt > Date.now())
      reportAudit(context, tenant, {
        action: "grant.revoked",
        owner: principal.owner,
        target: id,
        detail: grantDetail(revoked),
      });
    status = 204;

    return privateNoContent();
  } finally {
    finishSpan(span, status);
  }
});

app.all("*", async (context) => {
  const request = context.req.raw;
  const requestUrl = new URL(request.url);
  const incoming = route(requestUrl, request.method);

  if (!incoming) return failure(404, "unsupported_route");

  const token = sandboxToken(request, incoming);
  const isGit = incoming.type === "git";

  if (!token) return failure(401, "grant_authentication_required", isGit);

  const tenant = await resolveTenant(context);

  if (!tenant) return failure(401, "grant_invalid", isGit);

  const store = tenant.store;

  const selector: IntegrationSelector =
    incoming.type === "gateway" ? { type: "gateway", id: incoming.id } : { type: "github" };

  const authorized = await store.authorize(
    await tokenHash(token),
    selector,
    request.headers.has("x-api-key"),
    tenant.id === defaultTenant ? ((await tenant.config()).limits ?? {}) : undefined,
    tripRequest(
      request,
      incoming.type === "gateway" ? "gateway" : incoming.type === "git" ? "git" : "github-api",
      incoming.type === "gateway" ? incoming.id : "",
      token,
    ),
  );

  if (authorized.status === "invalid") {
    alertOnTrip(context, tenant, authorized.trip);

    return failure(401, "grant_invalid", isGit);
  }

  if (authorized.status === "forbidden") return failure(403, "integration_forbidden");

  if (authorized.status === "over_quota") return failure(429, "tenant_request_limit");

  if (authorized.status !== "allowed") return failure(429, "grant_request_limit");

  const origin = parseTraceparent(authorized.traceparent);

  const span = startSpan(
    context.env,
    tenant.id,
    (work) => context.executionCtx.waitUntil(work),
    "gateway",
    undefined,
    origin,
  );

  let completed = false;

  let renewal: ReturnType<typeof setInterval> | undefined;

  const complete = (status: number, failed?: boolean, refund = false) => {
    if (completed) return;
    completed = true;
    clearInterval(renewal);
    finishSpan(span, status, failed);
    // A lost release holds a slot until the lease expires. It never widens access.
    context.executionCtx.waitUntil(store.release(authorized.leaseId, refund).catch(() => {}));
  };

  const { integration } = authorized;
  const target = upstreamRoute(incoming, integration);

  const path = decodedPath(requestUrl.pathname);

  const blockedEndpoint =
    target?.type === "http" &&
    ((tenant.id !== defaultTenant && isBrokerHost(context.env, request.url, target.url)) ||
      request.headers.has("upgrade") ||
      path === undefined ||
      path.includes(token) ||
      [...requestUrl.searchParams].some(
        ([name, value]) => name.includes(token) || value.includes(token),
      ));

  if (!target || blockedEndpoint) {
    complete(404, false, true);

    return failure(404, "unsupported_route");
  }

  let credential: UpstreamCredential | undefined;

  try {
    const tokens = context.env.GITHUB_APP_TOKENS;

    credential = await resolveCredential(integration, {
      workerSecrets: tenant.id === defaultTenant ? context.env : undefined,
      githubApp:
        tenant.id !== defaultTenant && tokens
          ? githubAppSource(tokens, tenant.id, runRepository(authorized.owner))
          : undefined,
      keyring: () => tenant.keyring(authorized.keyState),
    });
  } catch {
    complete(503, false, true);

    return failure(503, "credential_unavailable");
  }

  if (!credential) {
    complete(503, false, true);

    return failure(503, "credential_unavailable");
  }

  renewal = setInterval(() => {
    context.executionCtx.waitUntil(store.renewLease(authorized.leaseId).catch(() => {}));
  }, leaseTtlMs / 3);

  try {
    const response = await upstream(request, target, credential, token);

    return withCompletion(response, (failed) => complete(response.status, failed));
  } catch {
    complete(502);

    return failure(502, "upstream_unavailable");
  }
});

// Grants that GitHub Actions runs hold are owned by `github:<repository id>:<run id>`.
function runRepository(owner: string): number[] | undefined {
  const id = /^github:([1-9][0-9]{0,15}):/.exec(owner)?.[1];

  return id === undefined ? undefined : [Number(id)];
}

function decodedPath(path: string): string | undefined {
  try {
    return decodeURIComponent(path);
  } catch {
    return undefined;
  }
}

export default app;
