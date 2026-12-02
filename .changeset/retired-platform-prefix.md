---
"@beachside-internal/credential-broker": patch
---

Paths under `/v1/platform` answer `404 unsupported_route` again; in 0.5.0, `/v1/platform/info/refs` reached the Git proxy. Correction to the 0.5.0 note: a deployment without the `DIRECTORY` binding refuses platform calls with `tenancy_unconfigured`, and one with it but no tenant domain refuses `provision` with `tenant_domain_unconfigured`.
