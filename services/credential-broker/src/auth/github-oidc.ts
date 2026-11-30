import { createRemoteJWKSet, decodeJwt, jwtVerify } from "jose";
import { z } from "zod";
import type { GithubActionsPolicy } from "../config";
import type { Principal } from ".";

const issuer = "https://token.actions.githubusercontent.com";

const githubKeys = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks`));

const runId = z.string().regex(/^[1-9][0-9]{0,19}$/);

export async function githubActionsPrincipal(
  token: string,
  load: () => Promise<GithubActionsPolicy | undefined>,
): Promise<Principal | undefined> {
  if (token.split(".").length !== 3 || !hasGithubIssuer(token)) return;

  // A store failure surfaces as unavailable, not as a refused identity.
  const policy = await load();

  if (!policy) return;

  try {
    const { payload } = await jwtVerify(token, githubKeys, {
      issuer,
      audience: policy.audience,
      algorithms: ["RS256"],
      requiredClaims: ["exp", "iat", "sub"],
      maxTokenAge: 600,
    });

    if (payload.aud !== policy.audience) return;
    const run = runId.safeParse(payload.run_id);

    if (!run.success) return;

    const matching = policy.workflows.filter(
      (policy) =>
        payload.repository_id === policy.repositoryId &&
        payload.repository_owner_id === policy.repositoryOwnerId &&
        payload.repository === policy.repository &&
        payload.ref === policy.ref &&
        payload.workflow_ref === policy.workflowRef &&
        (policy.jobWorkflowRef === undefined
          ? payload.job_workflow_ref === undefined ||
            payload.job_workflow_ref === policy.workflowRef
          : payload.job_workflow_ref === policy.jobWorkflowRef) &&
        payload.event_name === policy.event,
    );

    if (!matching.length) return;

    return {
      kind: "github",
      owner: `github:${matching[0].repositoryId}:${run.data}`,
      integrations: [...new Set(matching.flatMap((rule) => rule.integrations))],
    };
  } catch {
    return;
  }
}

function hasGithubIssuer(token: string) {
  try {
    return decodeJwt(token).iss === issuer;
  } catch {
    return false;
  }
}
