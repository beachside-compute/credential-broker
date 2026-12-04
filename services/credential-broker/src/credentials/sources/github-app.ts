import type { GitHubAccessPreset, GitHubGrantScope } from "../../config";
import { credentialValue } from "../source";
import type { CredentialSource, GitHubAppReference } from "../source";

export type GitHubPermissionLevel = "read" | "write";

export type GitHubAppPermissions = Partial<
  Record<"metadata" | "contents" | "pull_requests" | "issues", GitHubPermissionLevel>
>;

export const presetPermissions: Record<GitHubAccessPreset, GitHubAppPermissions> = {
  "read-only": { metadata: "read", contents: "read", pull_requests: "read", issues: "read" },
  "pr-review": { metadata: "read", contents: "read", pull_requests: "write", issues: "write" },
  write: { metadata: "read", contents: "write", pull_requests: "write", issues: "write" },
};

/** The hosted control plane's RPC entrypoint that mints GitHub App installation tokens. */
export interface GitHubAppTokenService {
  installationToken(request: {
    tenant: string;
    installationId: number;
    repositoryIds?: number[];
    permissions?: GitHubAppPermissions;
  }): Promise<{ token: string; expiresAt: string }>;
}

export interface GitHubAppBindings {
  /** Present only on a hosted broker bound to the control plane. */
  GITHUB_APP_TOKENS?: GitHubAppTokenService;
}

// Asks the control plane on every use, so an installation it unlinks or suspends stops working at
// once. The control plane checks the link each time and reuses GitHub's hour-long tokens itself.
export function githubAppSource(
  service: GitHubAppTokenService,
  tenant: string,
  scope?: GitHubGrantScope | null,
): CredentialSource<GitHubAppReference> {
  return {
    async resolve({ installationId }) {
      const repositoryIds = scope?.repositoryIds;
      const permissions = scope?.preset ? presetPermissions[scope.preset] : undefined;

      const minted = await service.installationToken({
        tenant,
        installationId,
        ...(repositoryIds && { repositoryIds }),
        ...(permissions && { permissions }),
      });

      const value = credentialValue.safeParse(minted.token);

      return value.success ? { value: value.data } : undefined;
    },
  };
}
