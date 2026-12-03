---
"@beachside/credential-client": minor
---

Add a bearer-token auth provider (`{ token: (signal) => Promise<string> }`) to `CredentialBrokerAuth` and an optional `issuerToken(signal, origin)` provider to `runBrokerCli` so embedding CLIs and trusted callers can authenticate issuer operations (`status`, `grant issue|list|renew|revoke`) with short-lived trusted-issuer JWTs. When `issuerToken` is supplied to `runBrokerCli`, it takes precedence over `BEACHSIDE_BROKER_ISSUER_KEY` for issuer commands and over `BEACHSIDE_BROKER_ADMIN_KEY` for `status`, and receives the resolved broker origin for validation.
