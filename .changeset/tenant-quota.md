---
"@beachside-internal/credential-broker": minor
---

Cap hosted tenants' active grants and brokered requests per minute: set defaults with `tenantQuota` in `BROKER_CONFIG`, and override them per tenant with `PlatformControl.setQuota`. Tenant admins cannot change the quota, and `inspect` reports it.
