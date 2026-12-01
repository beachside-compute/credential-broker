---
"@beachside-internal/credential-broker": minor
---

`PlatformControl` can suspend and reactivate a tenant with `setStatus`, so a control plane can cut off an account it disables. Erasing tenants and rotating keys stay on `PlatformOperator`.
