---
"@beachside-internal/credential-broker": minor
---

Trusted issuers can serve their signing keys over an `ISSUER_KEYS` RPC binding (`keysFromService: true`), so a control plane in the broker's own Cloudflare account no longer depends on a public JWKS fetch.
