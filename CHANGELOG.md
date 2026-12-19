# @beachside/credential-client

## 0.11.0

### Minor Changes

- ad18961: Allow administrators to trust GitHub Actions workflows for the `issues` event and selected integrations. Existing rules keep their original event scope.

## 0.10.0

### Minor Changes

- 5fe2d0b: Add a built-in `gemini` integration kind for the Gemini API (`generativelanguage.googleapis.com`). Sandboxes may present the grant in `x-goog-api-key`, the header Gemini clients and the Antigravity CLI (`agy`) send, and the broker injects the real key in that header. Grants get `GEMINI_BASE_URL`, `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL`; `broker.sandbox()` also takes a `gemini` shorthand. `integration setup` offers Google Gemini. The gateway forwards model listing, `generateContent`, `streamGenerateContent`, `countTokens`, `embedContent` and `batchEmbedContents` on `/v1` and `/v1beta`. Grants in a `?key=` query parameter are refused.

## 0.9.0

### Minor Changes

- 59e363d: Administrators can revoke any grant, whoever issued it: `DELETE /v1/admin/grants/:id` and `admin.grants.revoke(id)`.
- 67a0301: Admin integration responses include `keyHint`, a masked API key such as `sk-or-…91ab`, for encrypted-store keys of at least 16 characters added or rotated from this release. Custom endpoints, Worker secrets and GitHub App credentials have none.

## 0.8.0

### Minor Changes

- 7b4f288: Add a bearer-token auth provider (`{ token: (signal) => Promise<string> }`) to `CredentialBrokerAuth` and an optional `issuerToken(signal, origin)` provider to `runBrokerCli` so embedding CLIs and trusted callers can authenticate issuer operations (`status`, `grant issue|list|renew|revoke`) with short-lived trusted-issuer JWTs. When `issuerToken` is supplied to `runBrokerCli`, it takes precedence over `BEACHSIDE_BROKER_ISSUER_KEY` for issuer commands and over `BEACHSIDE_BROKER_ADMIN_KEY` for `status`, and receives the resolved broker origin for validation.

## 0.7.0

### Minor Changes

- de847ac: Hosted tenants can add a GitHub integration backed by a GitHub App installation: `{ "source": "github-app", "installationId": <id> }`. The broker asks the control plane's token service, bound as `GITHUB_APP_TOKENS`, for an installation token on every use, so an installation the control plane unlinks stops working at once. The App's private key stays with the control plane. Brokers without that binding, and the default tenant, refuse this source.
- 9499ff9: Manage the GitHub Actions workflows a broker trusts at runtime with `workflow add`, `workflow list` and `workflow delete`, without redeploying. `BROKER_CONFIG.githubActions` seeds the list until the first change.

## 0.6.0

### Minor Changes

- 6e69fa2: Enable optional tenant subdomains with per-tenant storage, role keys, and limits. Add `setConfig` to the admin client for updating a hosted tenant's configuration.

## 0.5.0

### Minor Changes

- bc21af2: Canary alerts can go to an email address through Cloudflare Email Service. Set `BROKER_EMAIL_FROM` to an address on a domain onboarded to Email Sending, run `bun run deploy`, then add a destination with `alert add email <id> --to <address>`. Deployments without `BROKER_EMAIL_FROM` are unchanged.
