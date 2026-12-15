---
"@beachside-internal/credential-broker": minor
---

Admins can pass the workflow list's strong ETag in `If-Match` when adding or removing workflow trust. Concurrent edits return `412 workflows_changed` without applying a stale request. Existing clients can continue to omit the header. No migration is required.
