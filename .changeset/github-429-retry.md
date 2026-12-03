---
"@beachside-internal/credential-broker": patch
---

The broker now retries GitHub reads up to twice when GitHub answers 429: REST and GraphQL GETs, git `info/refs`, and `git-upload-pack` fetches. It waits for `Retry-After` when that's 5 seconds or less, and otherwise backs off briefly. GitHub sometimes throttles one Cloudflare egress address while others still work, and git doesn't retry a 429, so a single throttled hop used to fail a whole clone. Writes are never retried.
