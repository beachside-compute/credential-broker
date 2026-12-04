---
"@beachside-internal/credential-broker": minor
---

A hosted broker bound to the control plane's `AUDIT_EVENTS` RPC entrypoint reports each tenant's grant issues, renewals and revocations, and every canary trip, to the org's audit log. Reports go out after the response and never change it. Self-hosted brokers and the default tenant have no binding and report nothing.
