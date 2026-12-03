---
"@beachside-internal/credential-broker": patch
---

Self-hosted deployments now turn on Workers Logs with invocation logs, so the broker's responses (including 429s) can be read in the Cloudflare dashboard. Native HTTP tracing stays off. Set `"observability": { "enabled": false }` in `wrangler.local.jsonc` to opt out.
