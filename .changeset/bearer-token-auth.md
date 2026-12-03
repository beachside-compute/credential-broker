---
"@beachside/credential-client": minor
---

Add a bearer-token auth provider (`{ token: (signal) => Promise<string> }`) to `CredentialBrokerAuth` and an optional `issuerToken` provider to `runBrokerCli` so embedding CLIs and trusted callers can authenticate issuer operations (`status`, `grant issue|list|renew|revoke`) with short-lived trusted-issuer JWTs.
