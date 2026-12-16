import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { build } from "esbuild";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { convertV4MiniflareOptions, Miniflare, Response as RuntimeResponse } from "miniflare";
import { z } from "zod";
import type { V4WorkerOptions } from "miniflare";
import type { PlatformControl } from "../src/tenants/platform-rpc";
import type { TenantQuota } from "../src/tenants/quota";
import { brokerHosts, isBrokerHost, requestTenant } from "../src/tenants/hosts";
import { resealDestination, tripRequest } from "../src/canaries/alerts";
import type { GrantRegistry } from "../src/grants/registry";
import { localKeyService } from "../src/tenants/data-key";
import { parseConfig } from "../src/config";
import { matchesTag } from "../src/http";
import type { TrustedIssuer } from "../src/config";
import { createCredentialBrokerAdmin } from "../../../src/admin";

const admin = "default-admin-fixture-0123456789abcdef";

const issuer = "default-issuer-fixture-0123456789abcdef";

const domain = "broker.example.org";

const tenantA = "a".repeat(32);

const tenantB = "tenantbb";

const unknown = "unknown1";

const a = `${tenantA}.${domain}`;

const b = `${tenantB}.${domain}`;

const host = `${unknown}.${domain}`;

const integrationPath = "/v1/admin/integrations";

const gatewayPath = "/gateway/model/v1/responses";

const oidcIssuer = "https://token.actions.githubusercontent.com";

const grantToken = z.object({ id: z.string(), token: z.string().regex(/^bsg_[a-f0-9]{64}$/) });

const keys = z.object({ id: z.string(), adminKey: z.string(), issuerKey: z.string() });

const rotatedKey = z.object({ key: z.string() });

const policy = {
  repositoryId: "100",
  repositoryOwnerId: "200",
  repository: "beachside-compute/fixture",
  ref: "refs/heads/main",
  workflowRef: "beachside-compute/fixture/.github/workflows/test.yml@refs/heads/main",
  event: "push",
  integrations: ["model"],
} as const;

const github = await generateKeyPair("RS256");

const githubJwk = { ...(await exportJWK(github.publicKey)), kid: "fixture" };

const trustedIssuer = "https://authority.example.net";

const trustedAudience = `https://${domain}`;

const trustedJWKS = `${trustedIssuer}/.well-known/jwks.json`;

const trusted = await generateKeyPair("ES256");

const trustedJwk = { ...(await exportJWK(trusted.publicKey)), kid: "trusted-fixture" };

const rotated = await generateKeyPair("ES256");

const rotatedJwk = { ...(await exportJWK(rotated.publicKey)), kid: "rotated-fixture" };

const boundIssuer = "https://control.example.net";

const boundJWKS = `${boundIssuer}/.well-known/jwks.json`;

const policyEntry = {
  issuer: trustedIssuer,
  jwksUri: trustedJWKS,
  audience: trustedAudience,
  roles: ["admin", "issuer"],
} satisfies TrustedIssuer;

const rootKeys = JSON.stringify({
  v1: Buffer.alloc(32, 42).toString("base64url"),
  v2: Buffer.alloc(32, 58).toString("base64url"),
});

const worker = await build({
  entryPoints: [`${import.meta.dirname}/../../src/index.ts`],
  write: false,
  bundle: true,
  format: "esm",
  external: ["cloudflare:*"],
  loader: { ".sql": "text" },
});

function options(
  enabled = true,
  root = "v1",
  registry = true,
  policyEntry?: TrustedIssuer,
  routing = enabled,
  githubApp = false,
  tenantQuota?: TenantQuota,
) {
  const alerts: string[] = [];
  const keyFetches: string[] = [];

  const broker: V4WorkerOptions = {
    name: "broker",
    modules: true,
    script: worker.outputFiles[0].text,
    compatibilityDate: "2026-09-25",
    unsafeInspectDurableObjects: true,
    serviceBindings: {
      ISSUER_KEYS: { name: "issuer-keys", entrypoint: "IssuerKeys" },
      AUDIT_EVENTS: { name: "audit-events", entrypoint: "AuditEvents" },
      ...(githubApp && { GITHUB_APP_TOKENS: { name: "tokens", entrypoint: "Tokens" } }),
    },
    durableObjects: {
      ...(registry && { REGISTRY: { className: "GrantRegistry", useSQLite: true } }),
      ...(enabled && { DIRECTORY: { className: "TenantDirectory", useSQLite: true } }),
    },
    bindings: {
      BROKER_ADMIN_KEY: admin,
      BROKER_ISSUER_KEY: issuer,
      BROKER_ENCRYPTION_KEYS: rootKeys,
      BROKER_ENCRYPTION_KEY_VERSION: root,
      ...(routing && { BROKER_TENANT_DOMAIN: domain }),
      BROKER_HOST_ALIASES: "default-broker.example.net",
      BROKER_CONFIG: JSON.stringify({
        githubActions: { audience: "default-audience", workflows: [policy] },
        ...(policyEntry && { trustedIssuers: [policyEntry] }),
        ...(tenantQuota && { tenantQuota }),
      }),
    },
    async outboundService(request) {
      const url = new URL(request.url);

      if (url.href === `${oidcIssuer}/.well-known/jwks`)
        return RuntimeResponse.json({ keys: [githubJwk] });

      if (url.href === trustedJWKS) {
        keyFetches.push(url.href);

        return RuntimeResponse.json({ keys: [trustedJwk] });
      }

      if (
        url.hostname === "api.openai.com" ||
        url.hostname === "github.com" ||
        url.hostname === "api.github.com"
      )
        return RuntimeResponse.json({ auth: request.headers.get("authorization") });

      if (url.hostname === "alerts.example.net") {
        alerts.push(url.pathname);

        return RuntimeResponse.json({ received: true });
      }

      throw new Error("Unexpected fixture destination");
    },
  };

  const client: V4WorkerOptions = {
    name: "platform-client",
    modules: true,
    script: "export default {fetch: () => new Response(null, {status: 404})};",
    compatibilityDate: "2026-09-25",
    serviceBindings: {
      CONTROL: { name: "broker", entrypoint: "PlatformControl" },
      ISSUER_KEYS: { name: "issuer-keys", entrypoint: "IssuerKeys" },
      AUDIT_EVENTS: { name: "audit-events", entrypoint: "AuditEvents" },
      ...(githubApp && { GITHUB_APP_TOKENS: { name: "tokens", entrypoint: "Tokens" } }),
    },
  };

  // Stands in for the control plane's token service: installation 13 belongs to nobody.
  const tokens: V4WorkerOptions = {
    name: "tokens",
    modules: true,
    script: `import { WorkerEntrypoint } from "cloudflare:workers";
      let minted = 0;
      const calls = [];
      export class Tokens extends WorkerEntrypoint {
        installationToken({ tenant, installationId, repositoryIds, permissions }) {
          if (installationId === 13) throw new Error("installation_not_found");
          minted++;
          calls.push({ tenant, installationId, repositoryIds, permissions });
          return { token: \`ghs_\${tenant}_\${installationId}_\${minted}\`, expiresAt: new Date(Date.now() + 3600000).toISOString() };
        }
        calls() {
          return calls;
        }
      }
      export default { fetch: () => new Response(null, { status: 404 }) };`,
    compatibilityDate: "2026-09-25",
  };

  // Stands in for a control plane in the broker's own account, reachable only by service binding.
  const issuerKeys: V4WorkerOptions = {
    name: "issuer-keys",
    modules: true,
    script: `import { WorkerEntrypoint } from "cloudflare:workers";
      let served = 0;
      export class IssuerKeys extends WorkerEntrypoint {
        jwks({ issuer }) {
          if (issuer !== ${JSON.stringify(boundIssuer)}) throw new Error("unknown_issuer");
          // The control plane rotates a key in after its first answer.
          return served++ === 0
            ? { keys: [${JSON.stringify(trustedJwk)}] }
            : { keys: [${JSON.stringify(trustedJwk)}, ${JSON.stringify(rotatedJwk)}] };
        }
        served() {
          return served;
        }
      }
      export default { fetch: () => new Response(null, { status: 404 }) };`,
    compatibilityDate: "2026-09-25",
  };

  // Stands in for the control plane's audit log.
  const auditEvents: V4WorkerOptions = {
    name: "audit-events",
    modules: true,
    script: `import { WorkerEntrypoint } from "cloudflare:workers";
      const received = [];
      export class AuditEvents extends WorkerEntrypoint {
        record({ tenant, events }) {
          for (const event of events) received.push({ tenant, ...event });
        }
        received() {
          return received;
        }
      }
      export default { fetch: () => new Response(null, { status: 404 }) };`,
    compatibilityDate: "2026-09-25",
  };

  const workers = [broker, client, issuerKeys, auditEvents, ...(githubApp ? [tokens] : [])];

  return {
    alerts,
    keyFetches,
    worker: convertV4MiniflareOptions({ unsafeInspectDurableObjects: true, workers }),
  };
}

function fixture(
  enabled = true,
  registry = true,
  entry?: TrustedIssuer,
  routing = enabled,
  githubApp = false,
  tenantQuota?: TenantQuota,
) {
  const { worker, alerts, keyFetches } = options(
    enabled,
    "v1",
    registry,
    entry,
    routing,
    githubApp,
    tenantQuota,
  );

  const runtime = new Miniflare(worker);

  async function call<Payload>(
    hostname: string,
    path: string,
    key: string,
    method = "GET",
    payload?: Payload,
    ifMatch?: string,
  ) {
    const auth = key.startsWith("Basic ") ? key : `Bearer ${key}`;

    return runtime.dispatchFetch(`https://${hostname}${path}`, {
      method,
      headers: {
        authorization: auth,
        ...(payload && { "content-type": "application/json" }),
        ...(ifMatch !== undefined && { "if-match": ifMatch }),
      },
      ...(payload && { body: JSON.stringify(payload) }),
    });
  }

  type Control = Pick<
    PlatformControl,
    | "provision"
    | "list"
    | "inspect"
    | "setStatus"
    | "setQuota"
    | "rotateRoleKey"
    | "rewrap"
    | "rotateDataKey"
    | "erase"
    | "auditLog"
  >;

  const control = async () =>
    (await runtime.getBindings<{ CONTROL: Control }>("platform-client")).CONTROL;

  async function provision(id: string) {
    return keys.parse(await (await control()).provision({ id }));
  }

  async function seed(hostname: string, key: string, id: string, value: string, kind = "openai") {
    const reply = await call(hostname, integrationPath, key, "POST", {
      id,
      kind,
      credential: { source: "encrypted-store", value },
    });

    assert.equal(reply.status, 201);
    assert.equal(
      (await call(hostname, `/v1/admin/issuer-permissions/${id}`, key, "PUT")).status,
      200,
    );
  }

  const issue = (hostname: string, key: string, integration = "model") =>
    call(hostname, "/v1/grants", key, "POST", { integrations: [integration], ttlSeconds: 600 });

  const storage = (id: string) =>
    runtime.unsafeGetDurableObjectStorage("broker", "GrantRegistry", { name: `tenant/${id}` });

  return { runtime, alerts, keyFetches, call, control, provision, seed, issue, storage };
}

type Fixture = ReturnType<typeof fixture>;

async function error(response: Awaited<ReturnType<Fixture["call"]>>, status: number, code: string) {
  assert.equal(response.status, status);
  assert.deepEqual(await response.json(), { error: code });
}

async function jwt(audience: string) {
  return new SignJWT({
    repository_id: policy.repositoryId,
    repository_owner_id: policy.repositoryOwnerId,
    repository: policy.repository,
    ref: policy.ref,
    workflow_ref: policy.workflowRef,
    event_name: policy.event,
    run_id: "300",
  })
    .setProtectedHeader({ alg: "RS256", kid: "fixture" })
    .setIssuer(oidcIssuer)
    .setAudience(audience)
    .setSubject("fixture")
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(github.privateKey);
}

test("an explicitly empty If-Match cannot match a snapshot", async () => {
  // Miniflare strips zero-length headers before dispatch.
  assert.equal(await matchesTag("", { workflows: [] }), false);
});

test("host selection isolates authorization, data keys, credentials and limits", async () => {
  const broker = fixture();
  const { runtime, call, provision, seed, issue, storage } = broker;

  try {
    const [left, right] = await Promise.all([provision(tenantA), provision(tenantB)]);
    await Promise.all([
      seed(a, left.adminKey, "model", "upstream-a"),
      seed(b, right.adminKey, "model", "upstream-b"),
    ]);
    await error(
      await call(b, integrationPath, left.adminKey),
      401,
      "administrator_authentication_required",
    );
    await error(
      await call(domain, integrationPath, left.adminKey),
      401,
      "administrator_authentication_required",
    );
    await error(
      await call(a, integrationPath, admin),
      401,
      "administrator_authentication_required",
    );
    await error(await issue(b, left.issuerKey), 401, "orchestrator_authentication_required");
    await error(await issue(domain, left.issuerKey), 401, "orchestrator_authentication_required");
    await error(await issue(a, issuer), 401, "orchestrator_authentication_required");
    await error(await issue(a, left.adminKey), 401, "orchestrator_authentication_required");
    await error(
      await call(a, integrationPath, left.issuerKey),
      401,
      "administrator_authentication_required",
    );

    const [ga, gb] = await Promise.all([
      issue(a, left.issuerKey).then(async (r) => grantToken.parse(await r.json())),
      issue(b, right.issuerKey).then(async (r) => grantToken.parse(await r.json())),
    ]);

    await error(await call(b, gatewayPath, ga.token, "POST"), 401, "grant_invalid");
    await error(await call(domain, gatewayPath, ga.token, "POST"), 401, "grant_invalid");
    assert.deepEqual(await (await call(a, gatewayPath, ga.token, "POST")).json(), {
      auth: "Bearer upstream-a",
    });
    assert.deepEqual(await (await call(b, gatewayPath, gb.token, "POST")).json(), {
      auth: "Bearer upstream-b",
    });

    const client = createCredentialBrokerAdmin({
      url: `https://${a}`,
      apiKey: left.adminKey,
      fetch: async (request) => {
        const response = await runtime.dispatchFetch(request.url, {
          method: request.method,
          headers: Object.fromEntries(request.headers),
          body: request.body ? await request.text() : undefined,
        });

        return new Response(response.status === 204 ? null : await response.text(), {
          status: response.status,
        });
      },
    });

    const config = {
      limits: { model: { requestsPerMinute: 1 } },
      githubActions: { audience: `beachside-broker:${tenantA}`, workflows: [policy] },
    };

    await client.setConfig(config);
    assert.equal((await client.config()).limits.model.requestsPerMinute, 1);
    await error(
      await call(domain, "/v1/admin/config", admin, "PUT", {}),
      409,
      "config_managed_by_deployment",
    );
    await error(
      await call(b, "/v1/admin/config", right.adminKey, "PUT", config),
      400,
      "invalid_config",
    );
    assert.equal(
      (
        await call(b, "/v1/admin/config", right.adminKey, "PUT", {
          githubActions: { audience: `beachside-broker:${tenantB}`, workflows: [policy] },
        })
      ).status,
      204,
    );
    const path = "/v1/admin/workflows";

    const listTag = async (route = path) => {
      const { headers } = await call(a, route, left.adminKey);
      assert.equal(headers.get("cache-control"), "no-store, no-transform");
      const etag = headers.get("etag");
      assert.ok(etag);
      assert.match(etag, /^"[^"]+"$/);

      return etag;
    };

    const before = await listTag();
    const configPath = "/v1/admin/config";
    const settings = await listTag(configPath);
    assert.equal((await call(a, configPath, left.adminKey, "PUT", config, settings)).status, 204);

    const reusable = {
      ...policy,
      jobWorkflowRef: "beachside-compute/jobs/.github/workflows/reusable.yml@refs/heads/main",
    };

    const remove = `${path}?${new URLSearchParams({ workflowRef: policy.workflowRef, event: policy.event })}`;
    const invalidTags = (tag: string) => ['""', "*", `W/${tag}`, `${tag}, "other"`];

    for (const tag of invalidTags(before)) {
      await error(
        await call(a, path, left.adminKey, "POST", { workflow: reusable }, tag),
        412,
        "workflows_changed",
      );
      await error(
        await call(a, remove, left.adminKey, "DELETE", undefined, tag),
        412,
        "workflows_changed",
      );
    }

    for (const tag of invalidTags(settings)) {
      await error(await call(a, configPath, left.adminKey, "PUT", {}, tag), 412, "config_changed");
    }

    assert.equal(await listTag(), before);
    assert.equal(await listTag(configPath), settings);

    assert.equal(
      (await call(a, path, left.adminKey, "POST", { workflow: reusable }, before)).status,
      200,
    );
    await error(
      await call(a, configPath, left.adminKey, "PUT", config, settings),
      412,
      "config_changed",
    );
    await error(
      await call(a, remove, left.adminKey, "DELETE", undefined, before),
      412,
      "workflows_changed",
    );
    await error(
      await call(a, path, left.adminKey, "POST", { workflow: policy }, before),
      412,
      "workflows_changed",
    );
    assert.deepEqual((await client.workflows.list()).workflows, [policy, reusable]);
    assert.equal(
      (await call(a, remove, left.adminKey, "DELETE", undefined, await listTag())).status,
      200,
    );
    assert.deepEqual((await client.workflows.list()).workflows, []);
    const noTrust = await listTag(configPath);

    const racing = (requestsPerMinute: number) =>
      call(
        a,
        configPath,
        left.adminKey,
        "PUT",
        { limits: { model: { requestsPerMinute } } },
        noTrust,
      );

    const writes = await Promise.all([racing(2), racing(3)]);
    assert.deepEqual(writes.map((write) => write.status).sort(), [204, 412]);
    const updated = await client.config();
    assert.equal(updated.limits.model.requestsPerMinute, writes[0].status === 204 ? 2 : 3);
    assert.equal(updated.githubActions, null);
    await client.setConfig({ limits: config.limits });
    await error(
      await issue(a, await jwt(config.githubActions.audience)),
      401,
      "orchestrator_authentication_required",
    );
    await assert.rejects(client.workflows.add(policy, { audience: "other" }), {
      code: "CONFLICT",
    });
    assert.deepEqual(await client.workflows.add(policy), {
      source: "runtime",
      audience: `beachside-broker:${tenantA}`,
      workflows: [policy],
    });
    assert.equal((await client.config()).limits.model.requestsPerMinute, 1);
    assert.equal((await issue(a, await jwt(config.githubActions.audience))).status, 201);
    await error(
      await issue(b, await jwt(config.githubActions.audience)),
      401,
      "orchestrator_authentication_required",
    );
    await error(
      await issue(b, await jwt("default-audience")),
      401,
      "orchestrator_authentication_required",
    );

    const issued = await Promise.all(Array.from({ length: 98 }, () => issue(a, left.issuerKey)));
    assert.ok(issued.every((reply) => reply.status === 201));

    const fresh = grantToken.parse(await (await issue(a, left.issuerKey)).json());
    assert.equal((await call(a, gatewayPath, fresh.token, "POST")).status, 200);
    await error(await call(a, gatewayPath, fresh.token, "POST"), 429, "grant_request_limit");
    assert.equal((await call(b, gatewayPath, gb.token, "POST")).status, 200);

    await error(await issue(a, left.issuerKey), 429, "grant_limit");
    assert.equal((await issue(b, right.issuerKey)).status, 201);
    assert.equal((await call(a, `/v1/grants/${ga.id}`, left.issuerKey, "DELETE")).status, 204);

    await seed(a, left.adminKey, "git", "git-fixture-secret", "github");
    const git = grantToken.parse(await (await issue(a, left.issuerKey, "git")).json());
    const basic = `Basic ${Buffer.from(`x-access-token:${git.token}`).toString("base64")}`;
    assert.equal(
      (await call(a, "/org/repo.git/info/refs?service=git-upload-pack", basic)).status,
      200,
    );

    const [storeA, storeB] = await Promise.all([storage(tenantA), storage(tenantB)]);

    const [sealed] = await storeA.exec(
      "SELECT identity, credential FROM integrations WHERE id = 'model'",
    );

    await storeB.exec("DELETE FROM issuer_integrations");
    await storeB.exec(
      "UPDATE integrations SET identity = ?, credential = ? WHERE id = 'model'",
      sealed.identity,
      sealed.credential,
    );
    await storeB.exec(
      "UPDATE grants SET permissions = ? WHERE id = ?",
      JSON.stringify([sealed.identity]),
      gb.id,
    );
    await error(await call(b, gatewayPath, gb.token, "POST"), 503, "credential_unavailable");

    const [wrapped] = await storeA.exec("SELECT wrapped FROM data_keys");
    const [other] = await storeB.exec("SELECT wrapped FROM data_keys");
    assert.notEqual(wrapped.wrapped, other.wrapped);
    await storeB.exec("UPDATE data_keys SET wrapped = ?", wrapped.wrapped);
    await runtime.setOptions(options(true, "v2").worker);
    // A runtime restart clears the isolate's data-key cache.
    await error(await call(b, "/v1/status", right.adminKey), 503, "broker_unavailable");

    await (await broker.control()).rewrap({ id: tenantA });
    const [rewrapped] = await (await storage(tenantA)).exec("SELECT wrapped FROM data_keys");
    assert.equal(
      z.object({ keyVersion: z.literal("v2") }).safeParse(JSON.parse(String(rewrapped.wrapped)))
        .success,
      true,
    );
  } finally {
    await runtime.dispose();
  }
});

test("platform lifecycle hides missing tenants, rotates roles, and confines alerts", async () => {
  const { runtime, call, control, provision, seed, issue, storage, alerts } = fixture();

  try {
    const [left, right] = await Promise.all([provision(tenantA), provision(tenantB)]);
    await seed(a, left.adminKey, "model", "upstream-a");
    const grant = grantToken.parse(await (await issue(a, left.issuerKey)).json());
    const platform = await control();
    const listing = await platform.list({ limit: 1 });

    const page = z.object({
      tenants: z.tuple([z.object({ id: z.literal(tenantA) })]),
      next: z.literal(tenantA),
    });

    assert.ok(page.safeParse(listing).success);

    const key = "a".repeat(64);
    const notGranted = `bsg_${key}`;
    await error(
      await call(host, integrationPath, left.adminKey),
      401,
      "administrator_authentication_required",
    );
    await error(
      await call(`bad-id.${domain}`, integrationPath, left.adminKey),
      401,
      "administrator_authentication_required",
    );
    await error(
      await call(a, integrationPath, right.adminKey),
      401,
      "administrator_authentication_required",
    );

    for (const [hostname, credentials, path] of [
      [a, left, "/a"],
      [b, right, "/b"],
    ] as const) {
      assert.equal(
        (
          await call(hostname, "/v1/admin/alerts", credentials.adminKey, "POST", {
            id: "alert",
            kind: "webhook",
            url: `https://alerts.example.net${path}`,
          })
        ).status,
        201,
      );
    }

    await error(
      await call(a, "/v1/admin/alerts", left.adminKey, "POST", {
        id: "self",
        kind: "webhook",
        url: `https://${b}/`,
      }),
      400,
      "invalid_alert_destination",
    );
    await error(
      await call(a, "/v1/admin/alerts", left.adminKey, "POST", {
        id: "mail",
        kind: "email",
        to: "operator@example.org",
      }),
      400,
      "email_alerts_not_configured",
    );
    await error(
      await call(a, integrationPath, left.adminKey, "POST", {
        id: "internal",
        kind: "http",
        endpoint: { baseURL: "https://default-broker.example.net", headers: [] },
        credential: { source: "encrypted-store", values: {} },
      }),
      400,
      "invalid_integration",
    );
    const secretInput = { source: "worker-secret", binding: "CREDENTIAL_FIXTURE" };
    await error(
      await call(a, integrationPath, left.adminKey, "POST", {
        id: "internal",
        kind: "openai",
        credential: secretInput,
      }),
      400,
      "invalid_integration",
    );
    await error(
      await call(a, `${integrationPath}/model/credential`, left.adminKey, "PUT", secretInput),
      400,
      "invalid_integration",
    );

    const store = await storage(tenantA);

    for (const [path, method, code] of [
      [gatewayPath, "POST", "grant_invalid"],
      [integrationPath, "GET", "administrator_authentication_required"],
    ]) {
      const canary = grantToken.parse(
        await (
          await call(a, "/v1/admin/canaries", left.adminKey, "POST", { integrations: ["model"] })
        ).json(),
      );

      await store.exec("UPDATE alert_destinations SET last_alert_at = NULL");
      await error(await call(b, path, canary.token, method), 401, code);
      const expected = alerts.length + 1;
      await error(await call(a, path, canary.token, method), 401, code);

      for (let attempt = 0; alerts.length < expected && attempt < 40; attempt++) await delay(20);

      assert.equal(alerts.length, expected);
    }

    assert.deepEqual(alerts, ["/a", "/a"]);

    await store.exec(
      "UPDATE integrations SET credential = ? WHERE id = 'model'",
      JSON.stringify(secretInput),
    );
    await error(await call(a, gatewayPath, grant.token, "POST"), 503, "credential_unavailable");

    const rotated = rotatedKey.parse(
      await platform.rotateRoleKey({ id: tenantA, role: "admin" }),
    ).key;

    await error(
      await call(a, integrationPath, left.adminKey),
      401,
      "administrator_authentication_required",
    );
    assert.equal((await call(a, integrationPath, rotated)).status, 200);
    await platform.setStatus({ id: tenantA, status: "suspended" });

    for (const hostname of [a, host, b]) {
      await error(await call(hostname, gatewayPath, notGranted, "POST"), 401, "grant_invalid");
      await error(
        await call(hostname, "/v1/grants", issuer),
        401,
        "orchestrator_authentication_required",
      );
      await error(await call(hostname, "/v1/status", issuer), 401, "authentication_required");
      await error(await call(hostname, "/v1/platform/tenants", issuer), 404, "unsupported_route");
    }

    await platform.setStatus({ id: tenantA, status: "active" });
    assert.equal((await call(a, integrationPath, rotated)).status, 200);
    await platform.erase({ id: tenantA });
    await platform.erase({ id: tenantA });
    assert.deepEqual(await store.exec("SELECT id FROM tenant"), []);
    assert.deepEqual(await store.exec("SELECT id FROM integrations"), []);
    await assert.rejects(async () => platform.provision({ id: tenantA }), /tenant_exists/);
  } finally {
    await runtime.dispose();
  }
});

test("GitHub App installations get their tokens from the control plane, hosted only", async () => {
  const { runtime, call, provision, issue } = fixture(true, true, undefined, true, true);

  try {
    const keysA = await provision(tenantA);

    const app = (id: string, installationId: number, key = keysA.adminKey, host = a) =>
      call(host, integrationPath, key, "POST", {
        id,
        kind: "github",
        credential: { source: "github-app", installationId },
      });

    assert.equal((await app("github-app", 4242)).status, 201);
    await error(
      await call(a, integrationPath, keysA.adminKey, "POST", {
        id: "model-app",
        kind: "openai",
        credential: { source: "github-app", installationId: 4242 },
      }),
      400,
      "invalid_integration",
    );
    await error(await app("github-app", 4242, admin, domain), 400, "invalid_integration");

    const listed = await call(a, `${integrationPath}/github-app`, keysA.adminKey);
    assert.equal(
      z.object({ credentialSource: z.string() }).parse(await listed.json()).credentialSource,
      "github-app",
    );

    assert.equal(
      (await call(a, "/v1/admin/issuer-permissions/github-app", keysA.adminKey, "PUT")).status,
      200,
    );
    const grant = grantToken.parse(await (await issue(a, keysA.issuerKey, "github-app")).json());
    const basic = `Basic ${Buffer.from(`x-access-token:${grant.token}`).toString("base64")}`;

    const upstream = async () => {
      const reply = await call(a, "/org/repo.git/info/refs?service=git-upload-pack", basic);
      assert.equal(reply.status, 200);
      const { auth } = z.object({ auth: z.string() }).parse(await reply.json());

      return Buffer.from(auth.replace(/^Basic /, ""), "base64").toString();
    };

    const first = await upstream();
    assert.equal(first, `x-access-token:ghs_${tenantA}_4242_1`);
    // The control plane is asked on every use, so unlinking takes effect at once.
    assert.equal(await upstream(), `x-access-token:ghs_${tenantA}_4242_2`);

    assert.equal((await app("github-missing", 13)).status, 201);
    assert.equal(
      (await call(a, "/v1/admin/issuer-permissions/github-missing", keysA.adminKey, "PUT")).status,
      200,
    );

    const missing = grantToken.parse(
      await (await issue(a, keysA.issuerKey, "github-missing")).json(),
    );

    await error(
      await call(
        a,
        "/org/repo.git/info/refs?service=git-upload-pack",
        `Basic ${Buffer.from(`x-access-token:${missing.token}`).toString("base64")}`,
      ),
      503,
      "credential_unavailable",
    );
  } finally {
    await runtime.dispose();
  }
});

test("without the token service, GitHub App installations are refused", async () => {
  const { runtime, call, provision } = fixture();

  try {
    const keysA = await provision(tenantA);
    await error(
      await call(a, integrationPath, keysA.adminKey, "POST", {
        id: "github-app",
        kind: "github",
        credential: { source: "github-app", installationId: 4242 },
      }),
      400,
      "invalid_integration",
    );
  } finally {
    await runtime.dispose();
  }
});

test("unconfigured tenancy rejects hosted requests without the directory binding", async () => {
  const { runtime, call, control } = fixture(false);

  try {
    await assert.rejects(async () => (await control()).list(), /tenancy_unconfigured/);
    await error(await call(a, gatewayPath, `bsg_${"a".repeat(64)}`, "POST"), 401, "grant_invalid");
    assert.equal((await call(domain, "/v1/status", admin)).status, 200);
  } finally {
    await runtime.dispose();
  }
});

test("unknown subdomains never need a registry binding", async () => {
  const { runtime, call } = fixture(true, false);

  try {
    await error(
      await call(host, integrationPath, admin),
      401,
      "administrator_authentication_required",
    );
    await error(
      await call(host, gatewayPath, `bsg_${"a".repeat(64)}`, "POST"),
      401,
      "grant_invalid",
    );
  } finally {
    await runtime.dispose();
  }
});

test("host aliases normalize operator input and fail closed for invalid settings", () => {
  const bindings = {
    BROKER_TENANT_DOMAIN: domain,
    BROKER_HOST_ALIASES: " LOCAL.EXAMPLE.NET. , worker.account.workers.dev, ",
  };

  assert.deepEqual(brokerHosts(bindings).aliases, [
    "local.example.net",
    "worker.account.workers.dev",
  ]);
  assert.deepEqual(brokerHosts({ BROKER_HOST_ALIASES: "" }).aliases, []);
  assert.throws(() =>
    brokerHosts({
      BROKER_HOST_ALIASES: Array.from({ length: 33 }, (_, id) => `host${id}.example.net`).join(","),
    }),
  );
  assert.throws(() => brokerHosts({ BROKER_TENANT_DOMAIN: domain, BROKER_HOST_ALIASES: a }));
  assert.equal(requestTenant(bindings, "https://worker.account.workers.dev"), "default");
  assert.equal(requestTenant(bindings, "https://unlisted.account.workers.dev"), undefined);
  assert.equal(
    isBrokerHost(bindings, `https://${a}`, new URL("https://worker.account.workers.dev")),
    true,
  );
  assert.equal(isBrokerHost(bindings, `https://${a}`, new URL("https://api.example.net")), false);
});

interface SignedTokenOptions {
  role?: "admin" | "issuer";
  subject?: string;
  tenant?: string;
  audience?: string | string[];
  issuer?: string;
  expiration?: string;
  issuedAt?: number;
  integrations?: string[];
  githubScope?: { repositoryIds?: number[]; preset?: "read-only" | "pr-review" | "write" };
  algorithm?: "ES256" | "RS256";
}

async function signed({
  role = "issuer",
  subject = "agent-1",
  tenant = tenantA,
  audience = trustedAudience,
  issuer = trustedIssuer,
  expiration = "5m",
  issuedAt = Math.floor(Date.now() / 1_000),
  integrations,
  githubScope,
  algorithm = "ES256",
}: SignedTokenOptions = {}) {
  return new SignJWT({ role, tenant, integrations, ...(githubScope && { githubScope }) })
    .setProtectedHeader({ alg: algorithm, kid: "trusted-fixture" })
    .setIssuer(issuer)
    .setAudience(audience)
    .setSubject(subject)
    .setIssuedAt(issuedAt)
    .setExpirationTime(expiration)
    .sign(algorithm === "ES256" ? trusted.privateKey : github.privateKey);
}

test("trusted issuers can serve their keys over the ISSUER_KEYS binding", async () => {
  const entry: TrustedIssuer = {
    ...policyEntry,
    issuer: boundIssuer,
    jwksUri: boundJWKS,
    keysFromService: true,
  };

  const status = z.object({ role: z.enum(["admin", "issuer"]) });

  {
    const { runtime, call, provision } = fixture(true, true, entry);

    try {
      await provision(tenantA);
      const adminToken = await signed({ role: "admin", issuer: boundIssuer });

      assert.equal(
        status.parse(await (await call(a, "/v1/status", adminToken)).json()).role,
        "admin",
      );

      // A key rotated in after the broker cached the set verifies once the refetch gap passes.
      const rotatedToken = await new SignJWT({ role: "admin", tenant: tenantA })
        .setProtectedHeader({ alg: "ES256", kid: "rotated-fixture" })
        .setIssuer(boundIssuer)
        .setAudience(trustedAudience)
        .setSubject("agent-1")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(rotated.privateKey);

      const served = async () =>
        (
          await runtime.getBindings<{ ISSUER_KEYS: { served(): Promise<number> } }>(
            "platform-client",
          )
        ).ISSUER_KEYS.served();

      const rotatedStatuses = async () =>
        Promise.all(
          Array.from({ length: 3 }, async () => (await call(a, "/v1/status", rotatedToken)).status),
        );

      // Within the cooldown, misses don't ask the service again.
      assert.deepEqual(await rotatedStatuses(), [401, 401, 401]);
      assert.equal(await served(), 1);

      // After it, concurrent misses share one call, which brings in the rotated key.
      await new Promise((resolve) => setTimeout(resolve, 5_100));
      assert.deepEqual(await rotatedStatuses(), [200, 200, 200]);
      assert.equal(await served(), 2);
    } finally {
      await runtime.dispose();
    }
  }

  // Keys the service won't serve refuse the token rather than falling back to a public fetch.
  const { runtime, call, provision, keyFetches } = fixture(true, true, {
    ...entry,
    issuer: trustedIssuer,
    jwksUri: trustedJWKS,
  });

  try {
    await provision(tenantA);
    const adminToken = await signed({ role: "admin" });

    assert.equal((await call(a, "/v1/status", adminToken)).status, 401);
    assert.deepEqual(keyFetches, []);
  } finally {
    await runtime.dispose();
  }
});

test("trusted issuers act on one hosted subdomain and own only their subject's grants", async () => {
  const { runtime, call, control, provision, seed, issue } = fixture(true, true, policyEntry);

  try {
    const tenant = await provision(tenantA);
    await provision(tenantB);
    await seed(a, tenant.adminKey, "model", "trusted-model-fixture");
    const adminToken = await signed({ role: "admin" });
    const issuerToken = await signed();
    const agentTwo = await signed({ subject: "agent-2" });
    const status = z.object({ role: z.enum(["admin", "issuer"]) });

    assert.equal(
      status.parse(await (await call(a, "/v1/status", adminToken)).json()).role,
      "admin",
    );
    assert.equal(
      status.parse(await (await call(a, "/v1/status", issuerToken)).json()).role,
      "issuer",
    );
    await error(
      await call(a, integrationPath, issuerToken),
      401,
      "administrator_authentication_required",
    );
    await error(await issue(a, adminToken), 401, "orchestrator_authentication_required");

    const config = z.object({
      trustedIssuers: z.array(z.strictObject({ issuer: z.string(), roles: z.array(z.string()) })),
    });

    assert.deepEqual(
      config.parse(await (await call(a, "/v1/admin/config", adminToken)).json()).trustedIssuers,
      [{ issuer: trustedIssuer, roles: ["admin", "issuer"] }],
    );

    await seed(a, tenant.adminKey, "other", "trusted-other-fixture");
    const record = grantToken.parse(await (await issue(a, issuerToken)).json());
    const second = grantToken.parse(await (await issue(a, issuerToken, "other")).json());
    const narrowedToken = await signed({ integrations: ["model"] });
    const visible = z.object({ grants: z.array(z.object({ id: z.string() })) });
    assert.deepEqual(
      visible.parse(await (await call(a, "/v1/grants", narrowedToken)).json()).grants,
      [{ id: record.id }],
    );
    const broader = `/v1/grants/${second.id}`;
    await error(
      await call(a, broader + "/renew", narrowedToken, "POST", { ttlSeconds: 60 }),
      404,
      "grant_not_found",
    );
    assert.equal((await call(a, broader, narrowedToken, "DELETE")).status, 204);
    assert.equal(
      (await call(a, broader + "/renew", issuerToken, "POST", { ttlSeconds: 60 })).status,
      200,
    );
    const grantPath = `/v1/grants/${record.id}`;
    await error(
      await call(a, grantPath + "/renew", agentTwo, "POST", { ttlSeconds: 60 }),
      404,
      "grant_not_found",
    );
    assert.equal((await call(a, grantPath, agentTwo, "DELETE")).status, 204);
    assert.equal((await call(a, gatewayPath, record.token, "POST")).status, 200);
    assert.equal(
      (await call(a, grantPath + "/renew", issuerToken, "POST", { ttlSeconds: 60 })).status,
      200,
    );
    assert.equal((await call(a, grantPath, issuerToken, "DELETE")).status, 204);
    await error(await call(a, gatewayPath, record.token, "POST"), 401, "grant_invalid");

    const narrowed = await issue(a, await signed({ integrations: [] }));
    assert.equal(narrowed.status, 403);
    assert.deepEqual(await narrowed.json(), {
      error: "integration_forbidden",
      reason: "not_in_policy",
      integrations: ["model"],
    });

    for (const bad of [
      { audience: "https://another-broker.example.org" },
      { audience: [trustedAudience] },
      { issuer: "https://untrusted.example.org" },
      { expiration: "-1s" },
      { issuedAt: Math.floor(Date.now() / 1_000) - 601 },
      { algorithm: "RS256" },
      { subject: "a".repeat(129) },
      { tenant: tenantB },
    ] satisfies SignedTokenOptions[]) {
      await error(await issue(a, await signed(bad)), 401, "orchestrator_authentication_required");
    }

    await error(await issue(b, issuerToken), 401, "orchestrator_authentication_required");
    await error(await issue(domain, issuerToken), 401, "orchestrator_authentication_required");
    await error(
      await issue(host, await signed({ tenant: unknown })),
      401,
      "orchestrator_authentication_required",
    );
    await (await control()).setStatus({ id: tenantA, status: "suspended" });
    await error(await issue(a, issuerToken), 401, "orchestrator_authentication_required");
  } finally {
    await runtime.dispose();
  }
});

test("hosted grant and canary events reach the control plane's audit log", async () => {
  const { runtime, call, provision, seed, issue } = fixture(true, true, policyEntry);

  const reported = z.array(
    z.object({
      tenant: z.string(),
      action: z.string(),
      owner: z.string().nullable(),
      target: z.string(),
      detail: z.object({ label: z.string().nullable(), integrations: z.string().optional() }),
    }),
  );

  const received = async () =>
    reported.parse(
      await (
        await runtime.getBindings<{ AUDIT_EVENTS: { received(): Promise<object[]> } }>(
          "platform-client",
        )
      ).AUDIT_EVENTS.received(),
    );

  try {
    const tenant = await provision(tenantA);
    await seed(a, tenant.adminKey, "model", "audit-model-fixture");
    const issuerToken = await signed({ subject: "user:ada" });
    const record = grantToken.parse(await (await issue(a, issuerToken)).json());
    const grantPath = `/v1/grants/${record.id}`;

    assert.equal(
      (await call(a, grantPath + "/renew", issuerToken, "POST", { ttlSeconds: 60 })).status,
      200,
    );
    // Someone else's revoke changes nothing and records nothing.
    assert.equal((await call(a, grantPath, await signed({ subject: "x" }), "DELETE")).status, 204);
    assert.equal((await call(a, grantPath, issuerToken, "DELETE")).status, 204);

    const canary = grantToken.parse(
      await (
        await call(a, "/v1/admin/canaries", tenant.adminKey, "POST", {
          integrations: ["model"],
          label: "ci-bait",
        })
      ).json(),
    );

    await error(await call(a, gatewayPath, canary.token, "POST"), 401, "grant_invalid");

    for (let attempt = 0; (await received()).length < 4 && attempt < 40; attempt++) await delay(20);

    const events = await received();
    const owner = `trusted:${await sha256(trustedIssuer)}:user:ada`;

    assert.deepEqual(
      events.map(({ tenant: id, action, owner: by, target }) => [id, action, by, target]),
      [
        [tenantA, "grant.issued", owner, record.id],
        [tenantA, "grant.renewed", owner, record.id],
        [tenantA, "grant.revoked", owner, record.id],
        [tenantA, "canary.tripped", null, canary.id],
      ],
    );
    assert.equal(events[0]?.detail.integrations, "model");
    assert.equal(events[3]?.detail.label, "ci-bait");
  } finally {
    await runtime.dispose();
  }
});

async function sha256(text: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));

  return Buffer.from(digest).toString("hex");
}

test("a pinned issuer works on the default hostname without a directory", async () => {
  const entry: TrustedIssuer = { ...policyEntry, roles: ["issuer"], tenant: tenantA };
  const { runtime, call, seed, issue, control } = fixture(false, true, entry);

  try {
    assert.throws(() => parseConfig(JSON.stringify({ trustedIssuers: [policyEntry] })));
    assert.ok(
      parseConfig(JSON.stringify({ trustedIssuers: [policyEntry] }), true).trustedIssuers?.length,
    );

    await seed(domain, admin, "model", "pinned-model-fixture");
    assert.equal((await issue(domain, await signed())).status, 201);
    await error(
      await issue(domain, await signed({ tenant: tenantB })),
      401,
      "orchestrator_authentication_required",
    );
    await error(
      await call(domain, integrationPath, await signed({ role: "admin" })),
      401,
      "administrator_authentication_required",
    );
    await error(await issue(a, await signed()), 401, "orchestrator_authentication_required");
    await assert.rejects(async () => (await control()).list(), /tenancy_unconfigured/);
  } finally {
    await runtime.dispose();
  }
});

test("trusted issuers use HTTPS, or plain HTTP only on a loopback host", () => {
  const parse = (issuer: string) => {
    const entry = { ...policyEntry, issuer, jwksUri: `${issuer}/.well-known/jwks.json` };

    return parseConfig(JSON.stringify({ trustedIssuers: [entry] }), true).trustedIssuers?.[0];
  };

  for (const issuer of ["http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173"]) {
    assert.deepEqual(
      { issuer: parse(issuer)?.issuer, jwksUri: parse(issuer)?.jwksUri },
      { issuer, jwksUri: `${issuer}/.well-known/jwks.json` },
    );
  }

  for (const issuer of [
    "http://cloud.example.net",
    "http://localhost.example.net",
    "http://0.0.0.0:5173",
    "http://u:p@localhost:5173",
    "http://localhost@evil.example.org",
    "http://127.0.0.1:5173@internal.example.org",
  ])
    assert.throws(() => parse(issuer), issuer);
});

test("the control plane runs every platform operation over its private binding", async () => {
  const { runtime, call, control } = fixture();

  try {
    const CONTROL = await control();

    for (const path of ["/v1/platform/tenants", "/v1/platform/info/refs", "/v1/platform"]) {
      await error(await call(domain, path, `bsg_${"a".repeat(64)}`), 404, "unsupported_route");
    }

    const created = await CONTROL.provision({ id: tenantA });
    assert.equal((await CONTROL.inspect({ id: tenantA })).status, "active");
    assert.deepEqual(
      (await CONTROL.list()).tenants.map(({ id }) => id),
      [tenantA],
    );
    assert.equal((await call(a, "/v1/status", created.adminKey)).status, 200);
    await assert.rejects(async () => CONTROL.provision({ id: "default" }), /invalid_tenant/);

    await CONTROL.setStatus({ id: tenantA, status: "suspended" });
    assert.equal((await CONTROL.inspect({ id: tenantA })).status, "suspended");
    assert.equal((await call(a, "/v1/status", created.adminKey)).status, 401);
    await CONTROL.setStatus({ id: tenantA, status: "active" });
    assert.equal((await call(a, "/v1/status", created.adminKey)).status, 200);
    await assert.rejects(
      async () => CONTROL.setStatus({ id: "missingtenant0", status: "active" }),
      /tenant_not_found/,
    );
    await CONTROL.setStatus({ id: tenantA, status: "suspended" });
    assert.equal((await CONTROL.inspect({ id: tenantA })).status, "suspended");
    await CONTROL.rotateRoleKey({ id: tenantA, role: "admin" });
    await CONTROL.erase({ id: tenantA });

    const audit = await CONTROL.auditLog();
    const page = await CONTROL.auditLog({ limit: 1, tenant: tenantA });
    assert.equal(page.records[0].operation, "erase");
    assert.equal(
      (await CONTROL.auditLog({ before: page.next!, limit: 1 })).records[0].operation,
      "rotate_admin",
    );
    assert.deepEqual(
      audit.records.map(({ actor, operation, outcome }) => ({ actor, operation, outcome })),
      [
        { actor: "control-binding", operation: "erase", outcome: "ok" },
        { actor: "control-binding", operation: "rotate_admin", outcome: "ok" },
        { actor: "control-binding", operation: "suspend", outcome: "ok" },
        { actor: "control-binding", operation: "reactivate", outcome: "failed" },
        { actor: "control-binding", operation: "reactivate", outcome: "ok" },
        { actor: "control-binding", operation: "suspend", outcome: "ok" },
        { actor: "control-binding", operation: "provision", outcome: "ok" },
      ],
    );
  } finally {
    await runtime.dispose();
  }
});

/**
 * The Workers runtime clock can't be controlled from this harness. Per-minute assertions run
 * again when a minute boundary passed while they ran, since rollover legitimately resets counts.
 */
async function inOneMinute(check: () => Promise<void>) {
  for (let attempt = 1; ; attempt++) {
    const window = Math.floor(Date.now() / 60_000);

    try {
      return await check();
    } catch (failure) {
      if (attempt > 2 || Math.floor(Date.now() / 60_000) === window) throw failure;
    }
  }
}

test("the deployment's default quota caps every tenant until the control plane overrides it", async () => {
  const defaults = { activeGrants: 2, requestsPerMinute: 1 };

  const { runtime, call, control, seed, issue } = fixture(
    true,
    true,
    undefined,
    true,
    false,
    defaults,
  );

  try {
    const CONTROL = await control();

    const [left, right] = await Promise.all([
      CONTROL.provision({ id: tenantA }),
      CONTROL.provision({ id: tenantB }),
    ]);

    await Promise.all([
      seed(a, left.adminKey, "model", "upstream-a"),
      seed(b, right.adminKey, "model", "upstream-b"),
    ]);

    const inspected = await CONTROL.inspect({ id: tenantA });
    assert.deepEqual(inspected.quota, defaults);
    assert.deepEqual(inspected.quotaOverrides, {});

    const [first, second] = await Promise.all([
      issue(a, left.issuerKey).then(async (r) => grantToken.parse(await r.json())),
      issue(a, left.issuerKey).then(async (r) => grantToken.parse(await r.json())),
    ]);

    await error(await issue(a, left.issuerKey), 429, "grant_limit");

    await CONTROL.setQuota({ id: tenantB, quota: { activeGrants: 3 } });
    assert.deepEqual((await CONTROL.inspect({ id: tenantB })).quota, {
      activeGrants: 3,
      requestsPerMinute: 1,
    });

    const issuedB = await Promise.all([1, 2, 3].map(() => issue(b, right.issuerKey)));
    assert.ok(issuedB.every((reply) => reply.status === 201));

    await inOneMinute(async () => {
      await CONTROL.setQuota({ id: tenantA, quota: { requestsPerMinute: 1 } });
      await error(
        await call(a, "/gateway/model/v1/not-proxied", first.token, "POST"),
        404,
        "unsupported_route",
      );
      assert.equal((await call(a, gatewayPath, first.token, "POST")).status, 200);
      await error(await call(a, gatewayPath, second.token, "POST"), 429, "tenant_request_limit");
    });

    await CONTROL.setQuota({ id: tenantA, quota: { requestsPerMinute: 5 } });
    assert.equal((await call(a, gatewayPath, second.token, "POST")).status, 200);

    await assert.rejects(
      async () => CONTROL.setQuota({ id: tenantA, quota: { activeGrants: 0 } }),
      /invalid_tenant_quota/,
    );
    await assert.rejects(
      async () => CONTROL.setQuota({ id: "unknowntenant", quota: {} }),
      /tenant_not_found/,
    );

    await CONTROL.setQuota({ id: tenantB, quota: { activeGrants: 4 } });
    assert.deepEqual((await CONTROL.inspect({ id: tenantB })).quotaOverrides, { activeGrants: 4 });

    const renew = (id: string) =>
      call(a, `/v1/grants/${id}/renew`, left.issuerKey, "POST", { ttlSeconds: 600 });

    await CONTROL.setQuota({ id: tenantA, quota: { activeGrants: 1 } });
    await error(await renew(first.id), 429, "grant_limit");

    await CONTROL.setQuota({ id: tenantA, quota: {} });
    assert.deepEqual((await CONTROL.inspect({ id: tenantA })).quota, defaults);
    assert.equal((await renew(first.id)).status, 200);
  } finally {
    await runtime.dispose();
  }
});

test("platform provisioning requires a hostname suffix", async () => {
  const { runtime, control } = fixture(true, true, undefined, false);

  try {
    const CONTROL = await control();

    await assert.rejects(
      async () => CONTROL.provision({ id: tenantA }),
      /tenant_domain_unconfigured/,
    );
    assert.deepEqual((await CONTROL.list()).tenants, []);
  } finally {
    await runtime.dispose();
  }
});

test("a platform audit row remains visible after an outcome write fails", async () => {
  const { runtime, control } = fixture();

  try {
    const CONTROL = await control();

    await CONTROL.provision({ id: tenantA });

    const directory = await runtime.unsafeGetDurableObjectStorage("broker", "TenantDirectory", {
      name: "tenant-directory",
    });

    await directory.exec(
      "CREATE TRIGGER fixture_audit_failure BEFORE UPDATE OF outcome ON platform_audit BEGIN SELECT RAISE(FAIL, 'fixture fault'); END",
    );
    const result = await CONTROL.rotateRoleKey({ id: tenantA, role: "issuer" });
    assert.equal(result.role, "issuer");
    await directory.exec(
      "UPDATE platform_audit SET started_at = 0 WHERE operation = 'rotate_issuer'",
    );

    const [{ outcome, completion }] = (await CONTROL.auditLog({ limit: 1 })).records;
    assert.equal(outcome, null);
    assert.equal(completion, "unconfirmed");
  } finally {
    await runtime.dispose();
  }
});

test("tenant data key rotation resumes and retires the old key only after resealing", async () => {
  const { runtime, call, control, provision, seed, issue, storage } = fixture();

  try {
    const tenant = await provision(tenantA);
    const other = await provision(tenantB);
    await seed(a, tenant.adminKey, "model", "rotation-a");
    await seed(b, other.adminKey, "model", "rotation-b");
    const grant = grantToken.parse(await (await issue(a, tenant.issuerKey)).json());

    assert.equal(
      (
        await call(a, "/v1/admin/alerts", tenant.adminKey, "POST", {
          id: "alerts",
          kind: "webhook",
          url: "https://alerts.example.net/rotation",
        })
      ).status,
      201,
    );

    const store = await storage(tenantA);
    const [destination] = await store.exec("SELECT config FROM alert_destinations");
    const [credential] = await store.exec("SELECT credential FROM integrations WHERE id = 'model'");
    const platform = await control();

    assert.equal((await call(a, gatewayPath, grant.token, "POST")).status, 200);

    await store.exec(
      "UPDATE alert_destinations SET config = json_set(config, '$.ciphertext', 'corrupt')",
    );
    await store.exec(
      "UPDATE integrations SET credential = json_set(credential, '$.ciphertext', 'corrupt') WHERE id = 'model'",
    );
    await assert.rejects(
      async () => platform.rotateDataKey({ id: tenantA }),
      /tenant_ciphertext_unavailable: integration model/,
    );

    await store.exec(
      "UPDATE integrations SET credential = ? WHERE id = 'model'",
      credential.credential,
    );
    await assert.rejects(
      async () => platform.rotateDataKey({ id: tenantA }),
      /tenant_ciphertext_unavailable: alert_destination alerts/,
    );
    assert.deepEqual(await store.exec("SELECT active_data_key AS version FROM tenant"), [
      { version: "t2" },
    ]);
    assert.deepEqual(await store.exec("SELECT version FROM data_keys ORDER BY version"), [
      { version: "t1" },
      { version: "t2" },
    ]);

    await seed(a, tenant.adminKey, "added", "rotation-new-write");
    assert.deepEqual(
      await store.exec(
        "SELECT json_extract(credential, '$.keyVersion') AS version FROM integrations WHERE id = 'added'",
      ),
      [{ version: "t2" }],
    );
    await store.exec("UPDATE alert_destinations SET config = ?", destination.config);

    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await platform.rotateDataKey({ id: tenantA, expectedKeyVersion: "t1" });
      assert.deepEqual(
        { id: result.id, keyVersion: result.keyVersion },
        {
          id: tenantA,
          keyVersion: "t2",
        },
      );
    }

    assert.deepEqual(await store.exec("SELECT version FROM data_keys"), [{ version: "t2" }]);
    const [updated] = await store.exec("SELECT credential FROM integrations WHERE id = 'model'");
    assert.notEqual(updated.credential, credential.credential);

    const delivery = await call(a, "/v1/admin/alerts/alerts/test", tenant.adminKey, "POST");
    assert.equal(delivery.status, 200);
    assert.equal(z.object({ delivered: z.boolean() }).parse(await delivery.json()).delivered, true);
    assert.deepEqual(await (await call(a, gatewayPath, grant.token, "POST")).json(), {
      auth: "Bearer rotation-a",
    });
    assert.deepEqual(await (await storage(tenantB)).exec("SELECT version FROM data_keys"), [
      { version: "t1" },
    ]);
  } finally {
    await runtime.dispose();
  }
});

test("a claimed canary delivery keeps the key snapshot across retirement", async () => {
  const { runtime, call, control, seed, storage } = fixture();

  try {
    const CONTROL = await control();

    const tenant = await CONTROL.provision({ id: tenantA });
    await seed(a, tenant.adminKey, "model", "rotation-canary");
    assert.equal(
      (
        await call(a, "/v1/admin/alerts", tenant.adminKey, "POST", {
          id: "alerts",
          kind: "webhook",
          url: "https://alerts.example.net/rotation",
        })
      ).status,
      201,
    );

    const canary = grantToken.parse(
      await (
        await call(a, "/v1/admin/canaries", tenant.adminKey, "POST", {
          integrations: ["model"],
        })
      ).json(),
    );

    const namespace = await runtime.getDurableObjectNamespace("REGISTRY");

    // SAFETY: This fixture binds REGISTRY to GrantRegistry, whose tripCanary method claims the sealed alert.
    const registry: Pick<GrantRegistry, "tripCanary"> = namespace.getByName(
      `tenant/${tenantA}`,
    ) as never;

    const trip = await registry.tripCanary(
      { id: canary.id },
      tripRequest(new Request(`https://${a}/`), "revoke"),
    );

    assert.ok(trip?.keyState);
    const [delivery] = trip.deliveries;
    assert.equal(delivery.config.keyVersion, "t1");

    const rotation = await CONTROL.rotateDataKey({ id: tenantA, expectedKeyVersion: "t1" });
    assert.equal(rotation.id, tenantA);
    assert.equal(rotation.keyVersion, "t2");
    assert.deepEqual(await (await storage(tenantA)).exec("SELECT version FROM data_keys"), [
      { version: "t2" },
    ]);

    const oldKey = trip.keyState.keys.find(({ version }) => version === delivery.config.keyVersion);
    assert.ok(oldKey);

    const key = await localKeyService({ BROKER_ENCRYPTION_KEYS: rootKeys }).unwrapDataKey(
      oldKey.wrapped,
      { tenant: tenantA, version: oldKey.version },
    );

    const recovered = await resealDestination(delivery, {
      active: oldKey.version,
      keys: new Map([[oldKey.version, key]]),
    });

    assert.ok(recovered);
  } finally {
    await runtime.dispose();
  }
});

async function setupGitHubAppTenant() {
  const entry: TrustedIssuer = {
    ...policyEntry,
    issuer: boundIssuer,
    jwksUri: boundJWKS,
    keysFromService: true,
  };

  const env = fixture(true, true, entry, undefined, true);
  const keysA = await env.provision(tenantA);

  assert.equal(
    (
      await env.call(a, integrationPath, keysA.adminKey, "POST", {
        id: "github-app",
        kind: "github",
        credential: { source: "github-app", installationId: 4242 },
      })
    ).status,
    201,
  );
  assert.equal(
    (await env.call(a, "/v1/admin/issuer-permissions/github-app", keysA.adminKey, "PUT")).status,
    200,
  );

  const tokenCalls = async () =>
    (
      await env.runtime.getBindings<{
        GITHUB_APP_TOKENS: {
          calls(): Promise<
            {
              tenant: string;
              installationId: number;
              repositoryIds?: number[];
              permissions?: Record<string, string>;
            }[]
          >;
        };
      }>("platform-client")
    ).GITHUB_APP_TOKENS.calls();

  return {
    ...env,
    keysA,
    tokenCalls,
    ghPolicy: { ...policy, integrations: ["github-app"] },
    audience: `beachside-broker:${tenantA}`,
  };
}

test("default workflow policy scopes GitHub App tokens to its repository with pr-review restrictions", async () => {
  const { runtime, call, issue, keysA, tokenCalls, ghPolicy, audience } =
    await setupGitHubAppTenant();

  try {
    assert.equal(
      (await call(a, "/v1/admin/workflows", keysA.adminKey, "POST", { workflow: ghPolicy })).status,
      200,
    );

    const grant = grantToken.parse(
      await (await issue(a, await jwt(audience), "github-app")).json(),
    );

    const basic = `Basic ${Buffer.from(`x-access-token:${grant.token}`).toString("base64")}`;

    assert.equal(
      (await call(a, "/api/v3/repos/beachside-compute/fixture", grant.token)).status,
      200,
    );
    assert.equal(
      (
        await call(
          a,
          "/api/v3/repos/beachside-compute/fixture/issues/1/comments",
          grant.token,
          "POST",
          { body: "looks good" },
        )
      ).status,
      200,
    );
    assert.equal(
      (
        await call(
          a,
          "/api/v3/repos/beachside-compute/fixture/pulls/1/reviews",
          grant.token,
          "POST",
          { event: "COMMENT" },
        )
      ).status,
      200,
    );
    assert.equal(
      (await call(a, "/beachside-compute/fixture.git/info/refs?service=git-upload-pack", basic))
        .status,
      200,
    );

    await error(
      await call(a, "/beachside-compute/fixture.git/info/refs?service=git-receive-pack", basic),
      403,
      "github_scope_forbidden",
    );
    await error(
      await call(a, "/beachside-compute/fixture.git/git-receive-pack", basic, "POST"),
      403,
      "github_scope_forbidden",
    );
    await error(
      await call(a, "/api/v3/repos/beachside-compute/fixture/pulls/1/merge", grant.token, "PUT"),
      403,
      "github_scope_forbidden",
    );
    await error(
      await call(
        a,
        "/api/v3/repos/beachside-compute/fixture/pulls/1/update-branch",
        grant.token,
        "PUT",
      ),
      403,
      "github_scope_forbidden",
    );

    const calls = await tokenCalls();
    assert.equal(calls.length, 4);
    assert.deepEqual(calls[0], {
      tenant: tenantA,
      installationId: 4242,
      repositoryIds: [100],
      permissions: {
        metadata: "read",
        contents: "read",
        pull_requests: "write",
        issues: "write",
      },
    });
  } finally {
    await runtime.dispose();
  }
});

test("read-only workflow preset requests read permissions and blocks REST writes and git push", async () => {
  const { runtime, call, issue, keysA, tokenCalls, ghPolicy, audience } =
    await setupGitHubAppTenant();

  try {
    assert.equal(
      (
        await call(a, "/v1/admin/workflows", keysA.adminKey, "POST", {
          workflow: { ...ghPolicy, githubAccess: "read-only" },
        })
      ).status,
      200,
    );

    const grant = grantToken.parse(
      await (await issue(a, await jwt(audience), "github-app")).json(),
    );

    const basic = `Basic ${Buffer.from(`x-access-token:${grant.token}`).toString("base64")}`;

    assert.equal(
      (await call(a, "/api/v3/repos/beachside-compute/fixture", grant.token)).status,
      200,
    );
    await error(
      await call(
        a,
        "/api/v3/repos/beachside-compute/fixture/issues/1/comments",
        grant.token,
        "POST",
        { body: "blocked" },
      ),
      403,
      "github_scope_forbidden",
    );
    await error(
      await call(a, "/beachside-compute/fixture.git/info/refs?service=git-receive-pack", basic),
      403,
      "github_scope_forbidden",
    );

    assert.deepEqual((await tokenCalls()).at(-1), {
      tenant: tenantA,
      installationId: 4242,
      repositoryIds: [100],
      permissions: {
        metadata: "read",
        contents: "read",
        pull_requests: "read",
        issues: "read",
      },
    });
  } finally {
    await runtime.dispose();
  }
});

test("write workflow preset with allRepositories omits repositoryIds and allows push and merge", async () => {
  const { runtime, call, issue, keysA, tokenCalls, ghPolicy, audience } =
    await setupGitHubAppTenant();

  try {
    assert.equal(
      (
        await call(a, "/v1/admin/workflows", keysA.adminKey, "POST", {
          workflow: { ...ghPolicy, githubAccess: "write", allRepositories: true },
        })
      ).status,
      200,
    );

    const grant = grantToken.parse(
      await (await issue(a, await jwt(audience), "github-app")).json(),
    );

    const basic = `Basic ${Buffer.from(`x-access-token:${grant.token}`).toString("base64")}`;

    assert.equal(
      (await call(a, "/beachside-compute/fixture.git/git-receive-pack", basic, "POST")).status,
      200,
    );
    assert.equal(
      (await call(a, "/api/v3/repos/beachside-compute/fixture/pulls/1/merge", grant.token, "PUT"))
        .status,
      200,
    );

    assert.deepEqual((await tokenCalls()).at(-1), {
      tenant: tenantA,
      installationId: 4242,
      repositoryIds: undefined,
      permissions: {
        metadata: "read",
        contents: "write",
        pull_requests: "write",
        issues: "write",
      },
    });
  } finally {
    await runtime.dispose();
  }
});

test("trusted-issuer JWT githubScope carries repositoryIds and preset into grants", async () => {
  const { runtime, call, issue, tokenCalls } = await setupGitHubAppTenant();

  try {
    const trustedJwt = await signed({
      role: "issuer",
      issuer: boundIssuer,
      integrations: ["github-app"],
      githubScope: { repositoryIds: [777], preset: "read-only" },
    });

    const grant = grantToken.parse(await (await issue(a, trustedJwt, "github-app")).json());

    assert.equal(
      (await call(a, "/api/v3/repos/beachside-compute/fixture", grant.token)).status,
      200,
    );
    await error(
      await call(
        a,
        "/api/v3/repos/beachside-compute/fixture/issues/1/comments",
        grant.token,
        "POST",
        { body: "blocked" },
      ),
      403,
      "github_scope_forbidden",
    );

    assert.deepEqual((await tokenCalls()).at(-1), {
      tenant: tenantA,
      installationId: 4242,
      repositoryIds: [777],
      permissions: {
        metadata: "read",
        contents: "read",
        pull_requests: "read",
        issues: "read",
      },
    });
  } finally {
    await runtime.dispose();
  }
});
