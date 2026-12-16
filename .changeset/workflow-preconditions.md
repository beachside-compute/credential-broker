---
"@beachside-internal/credential-broker": minor
---

Admins can pass the workflow list's strong ETag in `If-Match` when adding or removing workflow trust. Hosted tenants can also condition whole-config replacements on the config ETag so a stale limits edit cannot restore revoked trust. Concurrent edits return HTTP 412. Existing clients can continue to omit the header. No migration is required.
