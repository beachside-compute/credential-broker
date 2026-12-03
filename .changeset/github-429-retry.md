---
"@beachside-internal/credential-broker": patch
---

The broker now retries GitHub reads up to twice when GitHub answers 429: REST `GET`/`HEAD`, git `info/refs`, and `git-upload-pack` fetches. It waits for `Retry-After` when that's 5 seconds or less, backs off 0.5 s and then 1 s when there's no `Retry-After`, and returns the 429 unchanged when `Retry-After` is longer. GitHub sometimes throttles one Cloudflare egress address while others still work, and git doesn't retry a 429, so a single throttled hop used to fail a whole clone. Writes and GraphQL requests, which are always `POST`, are never retried.
