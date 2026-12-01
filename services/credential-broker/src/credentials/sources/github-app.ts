import { credentialValue } from "../source";
import type { CredentialSource, GitHubAppReference } from "../source";

/** The hosted control plane's RPC entrypoint that mints GitHub App installation tokens. */
export interface GitHubAppTokenService {
  installationToken(request: {
    tenant: string;
    installationId: number;
  }): Promise<{ token: string; expiresAt: string }>;
}

export interface GitHubAppBindings {
  /** Present only on a hosted broker bound to the control plane. */
  GITHUB_APP_TOKENS?: GitHubAppTokenService;
}

// Installation tokens last an hour. Reusing one until ten minutes before it expires keeps the
// control plane, and GitHub's token endpoint, out of most requests.
const reuseMs = 10 * 60_000;

const maxCached = 256;

const cache = new Map<string, { value: string; expiresAt: number }>();

export function githubAppSource(
  service: GitHubAppTokenService,
  tenant: string,
): CredentialSource<GitHubAppReference> {
  return {
    async resolve({ installationId }) {
      const key = `${tenant}/${installationId}`;
      const cached = cache.get(key);

      if (cached && cached.expiresAt - Date.now() > reuseMs) return { value: cached.value };

      const minted = await service.installationToken({ tenant, installationId });
      const value = credentialValue.safeParse(minted.token);
      const expiresAt = Date.parse(minted.expiresAt);

      if (!value.success || !Number.isFinite(expiresAt)) return;

      cache.delete(key);

      if (cache.size >= maxCached) cache.delete(cache.keys().next().value!);
      cache.set(key, { value: value.data, expiresAt });

      return { value: value.data };
    },
  };
}
