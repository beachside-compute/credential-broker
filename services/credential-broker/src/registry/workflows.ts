import type { GithubActionsPolicy, WorkflowPolicy } from "../config";
import { maxWorkflows, sameWorkflow } from "../config";
import { tenant } from "../tenants/schema";
import { githubActionsPolicy } from "../workflows/schema";
import type { RegistryStore } from "./shared";

export type WorkflowChange =
  | { type: "add"; audience?: string; workflow: WorkflowPolicy }
  | { type: "remove"; workflowRef: string; event?: WorkflowPolicy["event"] };

export type StoredWorkflows =
  | { managed: false }
  | { managed: true; githubActions: GithubActionsPolicy | undefined };

export type WorkflowChangeResult =
  | { status: "changed"; githubActions: GithubActionsPolicy | undefined }
  | { status: "audience_required" | "audience_mismatch" | "limit" | "not_found" };

function hostedTenant(store: RegistryStore) {
  return store.db.select({ id: tenant.id, config: tenant.config }).from(tenant).get();
}

export function storedWorkflows(store: RegistryStore): StoredWorkflows {
  const hosted = hostedTenant(store);

  if (hosted) return { managed: true, githubActions: hosted.config?.githubActions };

  const row = store.db.select().from(githubActionsPolicy).get();

  return row ? { managed: true, githubActions: row.policy ?? undefined } : { managed: false };
}

/** Apply one change. The built-in broker starts from its deployment policy, `seed`, the first time. */
export function changeWorkflows(
  store: RegistryStore,
  change: WorkflowChange,
  seed: GithubActionsPolicy | undefined,
): WorkflowChangeResult {
  const hosted = hostedTenant(store);
  const stored = storedWorkflows(store);
  const current = stored.managed ? stored.githubActions : seed;
  let workflows = [...(current?.workflows ?? [])];
  let audience = current?.audience;

  if (change.type === "add") {
    const required = hosted && `beachside-broker:${hosted.id}`;
    audience ??= change.audience ?? required;

    if (!audience) return { status: "audience_required" };

    if ((change.audience && change.audience !== audience) || (required && audience !== required))
      return { status: "audience_mismatch" };

    const index = workflows.findIndex((entry) => sameWorkflow(entry, change.workflow));

    if (index >= 0) workflows[index] = change.workflow;
    else if (workflows.length >= maxWorkflows) return { status: "limit" };
    else workflows.push(change.workflow);
  } else {
    const kept = workflows.filter(
      (entry) =>
        entry.workflowRef !== change.workflowRef ||
        (change.event !== undefined && entry.event !== change.event),
    );

    if (kept.length === workflows.length) return { status: "not_found" };
    workflows = kept;
  }

  const githubActions = audience && workflows.length ? { audience, workflows } : undefined;

  if (hosted) {
    store.db
      .update(tenant)
      .set({ config: { ...hosted.config, githubActions } })
      .run();
  } else {
    const row = { id: 1, policy: githubActions ?? null, updatedAt: Date.now() };
    store.db
      .insert(githubActionsPolicy)
      .values(row)
      .onConflictDoUpdate({ target: githubActionsPolicy.id, set: row })
      .run();
  }

  return { status: "changed", githubActions };
}
