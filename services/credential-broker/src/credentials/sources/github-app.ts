import { credentialValue } from "../source";
import type { CredentialSource, GitHubAppReference } from "../source";

/** The hosted control plane's RPC entrypoint that mints GitHub App installation tokens. */
export interface GitHubAppTokenService {
  installationToken(request: {
    tenant: string;
    installationId: number;
    /** Narrows the token to these repositories; without it, it reaches the whole installation. */
    repositoryIds?: number[];
  }): Promise<{ token: string; expiresAt: string }>;
}

export interface GitHubAppBindings {
  /** Present only on a hosted broker bound to the control plane. */
  GITHUB_APP_TOKENS?: GitHubAppTokenService;
}

// Asks the control plane on every use, so an installation it unlinks or suspends stops working at
// once. The control plane checks the link each time and reuses GitHub's hour-long tokens itself.
// A grant held by a GitHub Actions run passes its own repository, so the token reaches only that.
export function githubAppSource(
  service: GitHubAppTokenService,
  tenant: string,
  repositoryIds?: number[],
): CredentialSource<GitHubAppReference> {
  return {
    async resolve({ installationId }) {
      const minted = await service.installationToken({
        tenant,
        installationId,
        ...(repositoryIds && { repositoryIds }),
      });

      const value = credentialValue.safeParse(minted.token);

      return value.success ? { value: value.data } : undefined;
    },
  };
}
