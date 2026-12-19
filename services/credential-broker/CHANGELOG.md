# @beachside-internal/credential-broker

## 0.9.0

### Minor Changes

- ad18961: Allow administrators to trust GitHub Actions workflows for the `issues` event and selected integrations. Existing rules keep their original event scope.

## 0.8.0

### Minor Changes

- fd47246: Admins can pass the workflow list's strong ETag in `If-Match` when adding or removing workflow trust. Hosted tenants can also condition whole-config replacements on the config ETag so a stale limits edit cannot restore revoked trust. Concurrent edits return HTTP 412. Existing clients can continue to omit the header. No migration is required.

## 0.7.0

### Minor Changes

- 5fe2d0b: Add a built-in `gemini` integration kind for the Gemini API (`generativelanguage.googleapis.com`). Sandboxes may present the grant in `x-goog-api-key`, the header Gemini clients and the Antigravity CLI (`agy`) send, and the broker injects the real key in that header. Grants get `GEMINI_BASE_URL`, `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL`; `broker.sandbox()` also takes a `gemini` shorthand. `integration setup` offers Google Gemini. The gateway forwards model listing, `generateContent`, `streamGenerateContent`, `countTokens`, `embedContent` and `batchEmbedContents` on `/v1` and `/v1beta`. Grants in a `?key=` query parameter are refused.

## 0.6.0

### Minor Changes

- 59e363d: Administrators can revoke any grant, whoever issued it: `DELETE /v1/admin/grants/:id` and `admin.grants.revoke(id)`.
- 7014e6f: A hosted broker bound to the control plane's `AUDIT_EVENTS` RPC entrypoint reports each tenant's grant issues, renewals and revocations, and every canary trip, to the org's audit log. Reports go out after the response and never change it. Self-hosted brokers and the default tenant have no binding and report nothing.
- 67a0301: Admin integration responses include `keyHint`, a masked API key such as `sk-or-…91ab`, for encrypted-store keys of at least 16 characters added or rotated from this release. Custom endpoints, Worker secrets and GitHub App credentials have none.
- 8e55775: Trusted issuers can serve their signing keys over an `ISSUER_KEYS` RPC binding (`keysFromService: true`), so a control plane in the broker's own Cloudflare account no longer depends on a public JWKS fetch.

## 0.5.2

### Patch Changes

- 7f128dd: The broker now retries GitHub reads up to twice when GitHub answers 429: REST `GET`/`HEAD`, git `info/refs`, and `git-upload-pack` fetches. It waits for `Retry-After` when that's 5 seconds or less, backs off 0.5 s and then 1 s when there's no `Retry-After`, and returns the 429 unchanged when `Retry-After` is longer. GitHub sometimes throttles one Cloudflare egress address while others still work, and git doesn't retry a 429, so a single throttled hop used to fail a whole clone. Writes and GraphQL requests, which are always `POST`, are never retried.

## 0.5.1

### Patch Changes

- Paths under `/v1/platform` answer `404 unsupported_route` again; in 0.5.0, `/v1/platform/info/refs` reached the Git proxy. Correction to the 0.5.0 note: a deployment without the `DIRECTORY` binding refuses platform calls with `tenancy_unconfigured`, and one with it but no tenant domain refuses `provision` with `tenant_domain_unconfigured`.
- 225cfca: Self-hosted deployments now turn on Workers Logs with invocation logs, so the broker's responses (including 429s) can be read in the Cloudflare dashboard. Native HTTP tracing stays off. Set `"observability": { "enabled": false }` in `wrangler.local.jsonc` to opt out.

## 0.5.0

### Minor Changes

- b75994f: `PlatformControl` can suspend and reactivate a tenant with `setStatus`, so a control plane can cut off an account it disables.
- de847ac: Hosted tenants can add a GitHub integration backed by a GitHub App installation: `{ "source": "github-app", "installationId": <id> }`. The broker asks the control plane's token service, bound as `GITHUB_APP_TOKENS`, for an installation token on every use, so an installation the control plane unlinks stops working at once. The App's private key stays with the control plane. Brokers without that binding, and the default tenant, refuse this source.
- db4e744: Multi-tenant platform operations are RPC only. `PlatformControl` now carries every platform operation (it absorbs `PlatformOperator`, which is removed), and the optional platform HTTP API under `/v1/platform`, `BROKER_PLATFORM_HTTP_ENABLED`, the platform keys and `deploy:setup --platform-key-only` are gone. Single-tenant self-hosting is unchanged. Audit rows now record one actor, `control-binding`, for every operation, so the log no longer separates routine from operator calls. Without tenancy configured, platform calls fail with `tenancy_unconfigured`.
- 9499ff9: Manage the GitHub Actions workflows a broker trusts at runtime with `workflow add`, `workflow list` and `workflow delete`, without redeploying. `BROKER_CONFIG.githubActions` seeds the list until the first change.
- d94b708: Cap hosted tenants' active grants and brokered requests per minute: set defaults with `tenantQuota` in `BROKER_CONFIG`, and override them per tenant with `PlatformControl.setQuota`. Tenant admins cannot change the quota, and `inspect` reports it.

### Patch Changes

- dc312ff: Accept a trusted issuer and JWKS URI over plain HTTP on `localhost`, `127.0.0.1` or `[::1]`, so a control plane running locally can sign tokens for a local broker.

## 0.4.0

### Minor Changes

- 6e69fa2: Enable optional tenant subdomains with per-tenant storage, role keys, and limits. Add `setConfig` to the admin client for updating a hosted tenant's configuration.
- 09fe74d: Add private, separately scoped control and operator RPC entrypoints, record sensitive platform operations, and require an explicit opt-in to platform HTTP.
- fc42ad3: Rotate tenant data keys with resumable ciphertext migration and a version-aware cache of non-exportable keys.
- 257a153: Accept short-lived, role-scoped tokens from configured issuers for hosted tenants and pinned self-hosted brokers.

### Patch Changes

- f4fcc71: `bun run deploy` keeps a saved `BEACHSIDE_BROKER_URL` that points at one of the Worker's custom domains instead of switching it back to `workers.dev`.

## 0.3.0

### Minor Changes

- 3434c11: Customize Wrangler settings for your own deployment without editing the tracked config: put them in `services/credential-broker/wrangler.local.jsonc` (ignored by git, see `wrangler.local.jsonc.example`) and `bun run deploy` merges its top-level keys over `wrangler.jsonc`. For example, add `routes` with `custom_domain: true` to serve the broker on your own hostname alongside `workers.dev`.

## 0.2.0

### Minor Changes

- bc21af2: Canary alerts can go to an email address through Cloudflare Email Service. Set `BROKER_EMAIL_FROM` to an address on a domain onboarded to Email Sending, run `bun run deploy`, then add a destination with `alert add email <id> --to <address>`. Deployments without `BROKER_EMAIL_FROM` are unchanged.

## 0.1.0

### Minor Changes

- a690765: Establish the first tagged release of the self-hosted credential broker Worker so operators can deploy a specific version and track upgrade requirements.
