# @beachside/credential-client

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
