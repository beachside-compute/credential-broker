import { z } from "zod";
import { brokerIntegration } from "./integrations/definitions";
import type { IntegrationKind } from "./integrations/types";
import { tenantId, tenantRole } from "./tenants/identity";
import { tenantQuota } from "./tenants/quota";

export const integrationId = z.string().regex(/^[a-z][a-z0-9-]{0,31}$/);

/** Seven days, long enough for an always-on sandbox between renewals (with a static issuer key; a GitHub Actions run can only renew its own grants). */
export const maxGrantTtlSeconds = 604_800;

/** Printable ASCII without leading or trailing space, shown in grant listings. */
export const grantLabel = z.string().regex(/^[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?$/);

/** Feature level of the broker HTTP API, reported by `GET /v1/status`. */
export const apiVersion = 2;

export const workerSecretBinding = z.templateLiteral([
  "CREDENTIAL_",
  z.string().regex(/^[A-Z][A-Z0-9_]{0,79}$/),
]);

const id = z.string().regex(/^[1-9][0-9]{0,19}$/);

export const githubAccessPresets = ["read-only", "pr-review", "write"] as const;

export const githubAccessPreset = z.enum(githubAccessPresets);

export type GitHubAccessPreset = z.infer<typeof githubAccessPreset>;

export const githubGrantScope = z.strictObject({
  repositoryIds: z
    .array(z.number().int().positive().max(Number.MAX_SAFE_INTEGER))
    .min(1)
    .max(100)
    .optional(),
  preset: githubAccessPreset.optional(),
});

export type GitHubGrantScope = z.infer<typeof githubGrantScope>;

export const workflowPolicy = z
  .strictObject({
    repositoryId: id,
    repositoryOwnerId: id,
    repository: z.string().regex(/^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/),
    ref: z
      .string()
      .regex(/^refs\/(heads|tags)\/[^\s*?[\]]+$/)
      .max(512),
    workflowRef: z.string().min(1).max(512),
    jobWorkflowRef: z.string().min(1).max(512).optional(),
    event: z.enum(["push", "schedule", "workflow_dispatch", "workflow_run", "pull_request_target"]),
    integrations: z.array(integrationId).min(1).max(16),
    githubAccess: githubAccessPreset.optional(),
    allRepositories: z.boolean().optional(),
  })
  .superRefine((value, ctx) => {
    const prefix = `${value.repository}/.github/workflows/`;

    if (!value.workflowRef.startsWith(prefix) || !value.workflowRef.endsWith(`@${value.ref}`)) {
      ctx.addIssue({
        code: "custom",
        message: "workflowRef must identify the configured repository and ref",
      });
    }
  });

export type WorkflowPolicy = z.infer<typeof workflowPolicy>;

export const workflowAudience = z.string().min(1).max(256);

export const maxWorkflows = 32;

const githubActionsPolicy = z.strictObject({
  audience: workflowAudience,
  workflows: z.array(workflowPolicy).min(1).max(maxWorkflows),
});

export type GithubActionsPolicy = z.infer<typeof githubActionsPolicy>;

/** Two policies with the same key match the same tokens, so they are one entry. */
export function sameWorkflow(a: WorkflowPolicy, b: WorkflowPolicy) {
  return (
    a.repositoryId === b.repositoryId &&
    a.workflowRef === b.workflowRef &&
    a.jobWorkflowRef === b.jobWorkflowRef &&
    a.event === b.event
  );
}

const limitOverride = z.strictObject({
  requestsPerMinute: z.int().min(1).max(100_000).optional(),
  concurrentRequests: z.int().min(1).max(1_000).optional(),
});

export type RequestLimits = Record<string, z.infer<typeof limitOverride>>;

export function requestLimit(
  integration: { id: string; kind: IntegrationKind },
  limits: RequestLimits,
) {
  return {
    ...brokerIntegration(integration.kind).limit,
    ...(Object.hasOwn(limits, integration.id) && limits[integration.id]),
  };
}

const tenantConfiguration = z.strictObject({
  limits: z
    .record(integrationId, limitOverride)
    .refine((limits) => Object.keys(limits).length <= 100)
    .optional(),
  githubActions: githubActionsPolicy.optional(),
});

export type TenantConfig = z.infer<typeof tenantConfiguration>;

export function tenantConfigFor(id: string) {
  return tenantConfiguration.refine(
    (config) => !config.githubActions || config.githubActions.audience === `beachside-broker:${id}`,
  );
}

const loopback = new Set(["localhost", "127.0.0.1", "[::1]"]);

const issuerURL = z
  .url({ protocol: /^https?$/ })
  .max(2048)
  .refine((value) => {
    const url = URL.parse(value);

    if (!url || url.username || url.password || url.hash) return false;

    return url.protocol === "https:" || loopback.has(url.hostname);
  });

const trustedIssuer = z.strictObject({
  issuer: issuerURL,
  jwksUri: issuerURL,
  /**
   * Read the issuer's keys from the ISSUER_KEYS RPC binding instead of fetching `jwksUri`, for a
   * control plane in the broker's own Cloudflare account: a public fetch between those fails.
   */
  keysFromService: z.literal(true).optional(),
  audience: z.string().min(1).max(256),
  roles: z
    .array(tenantRole)
    .min(1)
    .max(2)
    .refine((roles) => new Set(roles).size === roles.length)
    .default(["issuer"]),
  tenant: tenantId.optional(),
});

export type TrustedIssuer = z.infer<typeof trustedIssuer>;

const configuration = tenantConfiguration.extend({
  /** Applies to every hosted tenant; the platform operator can override it per tenant. */
  tenantQuota: tenantQuota.optional(),
  workerSecretBindings: z.array(workerSecretBinding).max(100).default([]),
  trustedIssuers: z
    .array(trustedIssuer)
    .max(4)
    .refine((entries) => new Set(entries.map((entry) => entry.issuer)).size === entries.length)
    .optional(),
});

export type BrokerConfig = z.infer<typeof configuration>;

let cachedConfig: { raw: string; hosted: boolean; config: BrokerConfig } | undefined;

export class LoopbackIssuerDeploymentError extends Error {
  constructor() {
    super(
      "Plain HTTP trusted issuers on localhost work only under wrangler dev; deploy HTTPS issuers",
    );
  }
}

/** Refuses settings that only make sense locally, such as a loopback issuer, before a deploy. */
export function deploymentConfig(raw: string, hosted: boolean): BrokerConfig {
  const config = parseConfig(raw, hosted);

  if (
    config.trustedIssuers?.some(
      ({ issuer, jwksUri }) => !issuer.startsWith("https:") || !jwksUri.startsWith("https:"),
    )
  )
    throw new LoopbackIssuerDeploymentError();

  return config;
}

export class HostedIssuerConfigurationError extends Error {
  constructor() {
    super("Unpinned trusted issuers require BROKER_TENANT_DOMAIN");
  }
}

export function parseConfig(raw: string, hosted = false): BrokerConfig {
  if (cachedConfig?.raw === raw && cachedConfig.hosted === hosted) return cachedConfig.config;

  const result = configuration.safeParse(JSON.parse(raw));

  if (!result.success) throw new Error("Invalid broker configuration");

  if (!hosted && result.data.trustedIssuers?.some(({ tenant }) => !tenant))
    throw new HostedIssuerConfigurationError();

  cachedConfig = { raw, hosted, config: result.data };

  return result.data;
}
