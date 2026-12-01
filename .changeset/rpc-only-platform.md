---
"@beachside-internal/credential-broker": minor
---

Multi-tenant platform operations are RPC only. `PlatformControl` now carries every platform operation (it absorbs `PlatformOperator`, which is removed), and the optional platform HTTP API under `/v1/platform`, `BROKER_PLATFORM_HTTP_ENABLED`, the platform keys and `deploy:setup --platform-key-only` are gone. Single-tenant self-hosting is unchanged.
