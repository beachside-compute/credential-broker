---
"@beachside-internal/credential-broker": minor
---

Multi-tenant platform operations are RPC only. `PlatformControl` now carries every platform operation (it absorbs `PlatformOperator`, which is removed), and the optional platform HTTP API under `/v1/platform`, `BROKER_PLATFORM_HTTP_ENABLED`, the platform keys and `deploy:setup --platform-key-only` are gone. Single-tenant self-hosting is unchanged. Audit rows now record one actor, `control-binding`, for every operation, so the log no longer separates routine from operator calls. Without tenancy configured, platform calls fail with `tenancy_unconfigured`.
