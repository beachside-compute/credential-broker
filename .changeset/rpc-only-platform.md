---
"@beachside-internal/credential-broker": minor
---

Multi-tenant platform operations are RPC only. `PlatformControl` now carries every platform operation (it absorbs `PlatformOperator`, which is removed), and the optional platform HTTP API under `/v1/platform`, `BROKER_PLATFORM_HTTP_ENABLED`, the platform keys and `deploy:setup --platform-key-only` are gone. Single-tenant self-hosting is unchanged. Audit rows now record one actor, `control-binding`, for every operation, so the log no longer separates routine from operator calls. A deployment without the `DIRECTORY` binding refuses platform calls with `tenancy_unconfigured`; with it but no tenant domain, `provision` returns `tenant_domain_unconfigured`. Paths under `/v1/platform` keep answering `404 unsupported_route`.
