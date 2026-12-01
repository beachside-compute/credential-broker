---
"@beachside-internal/credential-broker": minor
---

Let the platform cap a hosted tenant's active grants and its brokered requests per minute with `PlatformControl.setQuota` or `PUT /v1/platform/tenants/:id/quota`. Tenant admins cannot change the quota, and `inspect` reports it.
