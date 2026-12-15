import { Hono } from "hono";
import { z } from "zod";
import { workflowAudience, workflowPolicy } from "../config";
import type { EncryptionKeyring } from "../credentials/sources/encrypted-store";
import { privateJson, readJson } from "../http";
import type { Worker } from "../http";
import { failure } from "../proxy/forward";
import type { WorkflowChange } from "../registry/workflows";
import type { Tenant, TenantWorkflows } from "../tenants/tenant";

type AdminWorker = Worker & { Variables: { keyring: EncryptionKeyring } };

const addInput = z.strictObject({
  audience: workflowAudience.optional(),
  workflow: workflowPolicy,
});

const removeInput = z.strictObject({
  workflowRef: workflowPolicy.shape.workflowRef,
  event: workflowPolicy.shape.event.optional(),
});

const refusals = {
  audience_required: [400, "workflow_audience_required"],
  audience_mismatch: [409, "workflow_audience_mismatch"],
  limit: [429, "workflow_limit"],
  not_found: [404, "workflow_not_found"],
  stale: [412, "workflows_changed"],
} as const;

function workflowView({ source, githubActions }: TenantWorkflows) {
  return {
    source,
    audience: githubActions?.audience ?? null,
    workflows: githubActions?.workflows ?? [],
  };
}

async function tag(current: TenantWorkflows) {
  const bytes = new TextEncoder().encode(JSON.stringify(workflowView(current)));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

  return `"workflows-${btoa(String.fromCharCode(...hash))}"`;
}

export const workflowAdminRoutes = new Hono<AdminWorker>();

workflowAdminRoutes.get("/workflows", async (context) => {
  const current = await context.get("tenant").workflows();
  const response = privateJson(workflowView(current));
  response.headers.set("etag", await tag(current));

  return response;
});

workflowAdminRoutes.post("/workflows", async (context) => {
  const input = addInput.safeParse(await readJson(context.req.raw, 8_192));

  if (!input.success) return failure(400, "invalid_workflow");

  return change(
    context.get("tenant"),
    { type: "add", ...input.data },
    context.req.header("if-match"),
  );
});

workflowAdminRoutes.delete("/workflows", async (context) => {
  const input = removeInput.safeParse({
    workflowRef: context.req.query("workflowRef"),
    event: context.req.query("event"),
  });

  if (!input.success) return failure(400, "invalid_workflow");

  return change(
    context.get("tenant"),
    { type: "remove", ...input.data },
    context.req.header("if-match"),
  );
});

async function change(tenant: Tenant, update: WorkflowChange, ifMatch?: string) {
  const current = await tenant.workflows();

  if (ifMatch !== undefined) {
    if (ifMatch !== (await tag(current))) return failure(412, "workflows_changed");
    update.expected = current;
  }

  const seed = current.source === "deployment" ? current.githubActions : undefined;
  const result = await tenant.store.changeWorkflows(update, seed);

  if (result.status !== "changed") {
    const [status, code] = refusals[result.status];

    return failure(status, code);
  }

  return privateJson(workflowView({ source: "runtime", githubActions: result.githubActions }));
}
