# DomainGuard: design decisions

| # | Decision | Why |
|---|---|---|
| 1 | **Run on an EC2 host that already exists**, in one Docker container (`--network host`, bound to 127.0.0.1:8090), behind that host's nginx and certificate. | The owner asked to reuse existing infrastructure rather than create new services. One container replaces 8 Lambdas, API Gateway, SQS, EventBridge and three DynamoDB tables. |
| 2 | **Data in the host's existing Postgres container** (new `domainguard` database and role). Fingerprints and alerts are JSONB. | Reuses what's running. JSONB keeps the verdict engine working on plain dicts. |
| 3 | **Cognito is the one AWS service kept**: email OTP on sign-up, reset codes and optional TOTP. | Nothing on the existing host can deliver email (SES is in sandbox), and Cognito's built-in sender is free at this scale. The existing pool was kept and its old stack slimmed down; no new pool was created. |
| 4 | **Confidential Cognito client**: every sign-up, sign-in, MFA and reset goes through the API with the client secret, which is read at startup by the instance role and never stored. | Closes the "call Cognito ForgotPassword directly" bypass without Lambda triggers. |
| 5 | **Daily sweep is an in-process scheduler** (02:00 UTC, two workers), with a host-only ops route to run it on demand. | Replaces EventBridge + SQS; a single worker process avoids duplicate runs. |
| 6 | **Fail-closed, but tuned:** registry RDAP servers via the IANA bootstrap; TLDs with no official RDAP use DNS-only; DNS SERVFAIL retries over DNS-over-HTTPS; a Safe result under 24 h old survives a transient error; Block/Freeze never relax. | The review showed fail-closed on flaky lookups blocked healthy domains. |
| 7 | **New owner-change signals** for domains with no baseline: `knownSince` (a registration date newer than the user's sign-up means Block), registered in the last 90 days, registrar transfer in the last 45 days, or a registrar change: Watch. | A private sale or transfer keeps the registration date, so these are the remaining public signals. |
| 8 | **Dashboard scoping:** admins (`ADMIN_EMAILS` or the Cognito `admins` group) see every domain; members see only their company's domain. | Well-Architected finding SEC03-BP01. |
| 9 | **API keys per user**, SHA-256 hashed, shown once, at most 5 active, revocable. | Replaces the single shared API Gateway key. |
| 10 | **Attack replay runs on the host** against the real API. A "before" run uses a host-only header to switch the guard off for that request. Victims use the reserved `.test` TLD and never receive email. | Safe, repeatable before/after measurement on the production build. |
| 11 | **Google sign-in** pinning logic is implemented (the Google account id is pinned; a change needs step-up) but the Google button stays off until a Google OAuth client is configured. | No Google OAuth client was provided. |
| 12 | **Account-level review findings** (long-lived root credentials, no CloudTrail trail, workload in the management account), **WAF** and **alarm routing** are left to the account owner. | They change account-wide security posture or add paid services, which the owner asked to avoid. |
