---
"@beachside-internal/credential-broker": minor
"@beachside/credential-client": minor
---

Hosted tenants can add a GitHub integration backed by a GitHub App installation: `{ "source": "github-app", "installationId": <id> }`. The broker gets one-hour installation tokens from the control plane's token service, bound as `GITHUB_APP_TOKENS`, and reuses each until ten minutes before it expires. The App's private key stays with the control plane. Brokers without that binding, and the default tenant, refuse this source.
