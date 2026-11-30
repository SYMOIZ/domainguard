# DomainGuard — Deployment Prompts (run in order, in the project folder with the design files)

Before you start, have ready: AWS Region, Google OAuth Client ID + Secret, one test domain you own.

---

## PROMPT 1 — Infrastructure

You are a senior AWS architect. We are building "DomainGuard" for the AWS Builder Center hackathon "Let the Agent Review You". Read every design file in this folder first so you understand the product.

PRODUCT CONTEXT
DomainGuard stops account takeover through expired email domains. When a company's domain expires, anyone can re-register it, recreate old staff emails (e.g. ali@acme-labs.io), and use "Forgot password" or "Sign in with Google" to take over accounts on apps those people used. Apps verify an email once and trust it forever. DomainGuard fingerprints each user's email domain (RDAP registration date, expiry, status, nameservers, MX), re-checks it daily and at every reset/Google login, and blocks email-based recovery when the domain changed owner or is dying.

YOUR TASK IN THIS STEP: infrastructure only, as code. No business logic yet.

Tooling
- AWS SAM (template.yaml), Python 3.12 runtime, my configured AWS CLI.
- One stack per environment: domainguard-v1 (before) and domainguard-v2 (after), using a parameter "GuardEnabled" (false/true).
- Tag every resource: Project=DomainGuard.

Resources
1. Amazon Cognito
   - User pool, email as username, email verification on.
   - Google as federated identity provider (I will give Client ID/secret; store the secret in AWS Secrets Manager, never in code).
   - TOTP MFA: OFF when GuardEnabled=false, OPTIONAL when true.
   - App client for the web app, hosted UI domain, callback URLs for localhost and the Amplify URL.
   - Lambda trigger hooks wired to placeholder functions: PreAuthentication, PostAuthentication, CustomMessage (reset emails).
2. DynamoDB (on-demand, point-in-time recovery on, encryption at rest)
   - Users: PK userId; email, domain, googleSub, createdAt. GSI on domain.
   - DomainFingerprints: PK domain; registeredAt, expiresAt, status[], nameservers[], mx[], verdict, lastChecked, history[].
   - Alerts: PK domain, SK timestamp; userId, action, verdict, reason. TTL 90 days.
3. API Gateway (REST)
   - POST /v1/check (API key required)
   - POST /public/check (no key, throttled 5 req/s, burst 10)
   - POST /auth/reset-request
   - GET /dashboard/overview, GET /dashboard/domains, GET /dashboard/domains/{domain}, GET /dashboard/alerts
   - Cognito authorizer on all /dashboard routes.
   - Usage plan + one demo API key. CORS for the Amplify domain.
4. Async sweep
   - SQS "domain-check-queue" with a DLQ (maxReceive 3).
   - EventBridge Scheduler: daily 02:00 UTC -> sweep Lambda.
5. Observability
   - CloudWatch log groups, 30-day retention, for every function.
   - Alarms: DLQ messages > 0, Lambda errors > 5 in 5 min, API 5xx > 1%.
6. IAM
   - One least-privilege role per Lambda.

Rules
- Ask me for the AWS Region, Google Client ID and secret before deploying.
- Ask me before creating anything that costs money beyond free tier.
- Deploy domainguard-v1 only. Print all stack outputs (user pool id, client id, API URL, API key id, table names, queue URL) and save them to outputs.json.
- Do not write business logic in this step.

---

## PROMPT 2 — Backend logic

Continue DomainGuard. Infrastructure is deployed; read template.yaml and outputs.json. Now write the real business logic in Python 3.12, replace the placeholder Lambdas, and redeploy. Respect GuardEnabled: when false, every guard returns "Safe" and does nothing (this is the v1 "before" app).

1. domain_check (shared module + Lambda)
   - Input: email or domain. Extract domain, lowercase, reduce to registrable domain.
   - Skip list (verdict "Skipped"): gmail.com, googlemail.com, outlook.com, hotmail.com, live.com, yahoo.com, icloud.com, me.com, proton.me, protonmail.com, aol.com, zoho.com.
   - RDAP: GET https://rdap.org/domain/<domain> (follow redirects, 5s timeout, 2 retries). Extract events registration, expiration, last changed, and the status array.
   - DNS: resolve NS and MX (dnspython).
   - If RDAP is unsupported for the TLD, use a DNS-only fingerprint and mark source "dns-only".
   - Return the fingerprint object plus a SHA-256 hash of it.
2. Verdict engine
   - Block: stored registeredAt differs from live registeredAt.
   - Freeze: status has "redemption period" or "pending delete", or domain no longer resolves.
   - Watch: expires within 30 days, or status has "auto renew period"/grace.
   - Safe: nothing changed.
   - NS or MX changed alone: Watch + reason "possible ownership change".
   - Lookup failure: "Unknown", treated as fail-closed.
   - Every verdict carries plain-English reasons.
3. Signup flow (PostAuthentication/PostConfirmation): on first login store user + baseline fingerprint if domain not seen.
4. reset_guard (POST /auth/reset-request and Cognito CustomMessage)
   - Before sending any reset email or magic link, run a live check.
   - Freeze/Block/Unknown: do NOT send the email; AdminUpdateUserAttributes email_verified=false; AdminUserGlobalSignOut; write Alert; return {"stepUp": true, "message": "Your company's email domain changed owner, so we need one more proof it's you."}
   - Safe/Watch/Skipped: allow the normal reset.
5. google_pin (PreAuthentication for Google identities)
   - Store Google "sub" on first Google login. Later, if sub differs or verdict is Block/Freeze, require MFA step-up. Never hard-block on sub alone.
6. daily_sweep
   - Scheduler Lambda reads all domains, sends one SQS message per domain in batches of 10. Worker Lambda re-checks, updates verdict and history, writes Alerts on any change.
7. Dashboard APIs
   - overview: domains watched, at risk (Watch+Freeze+Block), takeovers blocked (30 days), last scan time, 30-day series of reset attempts vs blocked.
   - domains: verdict, users count, registeredAt, expiresAt, days left, lastChecked.
   - domain detail: old vs new fingerprint diff, affected users, alerts.
8. public_api: POST /v1/check (API key) and POST /public/check (throttled): {email} -> {verdict, reasons, registeredAt, expiresAt, source}.
9. Tests
   - pytest for the verdict engine (all branches).
   - attack_replay.py: create 20 test users on MY test domain and on saved RDAP fixtures of re-registered domains; simulate the domain changing owner; attempt reset + Google login against v1 and v2; also check 200 stable real domains for false alarms (read-only RDAP lookups only). Output a markdown table: takeovers succeeded, time to detect, false alarms. Never touch real people's accounts.

Deploy, run unit tests, show me results, and confirm each endpoint with a sample request.

---

## PROMPT 3 — Frontend + deploy v1-before

Continue DomainGuard. Backend is live; read outputs.json and the design files (design.md and the prototype) in this folder. Build the frontend and deploy the "before" version.

Frontend
- React + Vite + TypeScript. Implement the design exactly: Inter + monospace, 1px hairline dividers, 6-8px radius, wordmark logo "DomainGuard", thin 1.5px line icons, no gradients, no icon circles, no donut charts.
- Pages and routes: Home /, Sign in /signin, Dashboard /app (Overview, Domains, Alerts, API keys, SDK, Settings), Domain detail /app/domains/:domain, Public checker /checker, Developers /developers, Demo /demo.
- Signature component: Domain Lifecycle Track (Registered, Active, Expiry, Grace 30d, Redemption 30d, Pending delete 5d, Re-registered) with marker and days remaining. Use it on Home hero (animated), Domain detail (large) and as a mini-track in table rows.
- Dashboard: 4 numbers with 30-day sparklines, "Expiring soon" table, live event feed (monospace), line chart of reset attempts vs blocked. Dark graphite theme (#0E0F11, #16181C, #26292F); amber #FFB020 Watch, red #E5484D Block, green #30A46C Safe.
- Domain detail: git-diff style fingerprint comparison, affected users, blocked attempts with timestamps.
- Developers: Stripe-style docs layout, npm/pip install tabs, request/response example, API key section.
- Demo: Before vs After split screen, counters "Takeovers: 20 of 20 → 0 of 20".
- Auth: Cognito hosted UI via amazon-cognito-identity-js or Amplify Auth, with "Continue with Google" and email login. Calls to API Gateway use the Cognito JWT for /dashboard and the API key for /v1/check. All config from environment variables, no secrets in the repo.
- Loading skeletons, empty states, hover and focus states, responsive.

Deployment
- Host on AWS Amplify Hosting (connect via CLI, manual zip deploy is fine if no repo is linked). Add the Amplify URL to Cognito callback URLs and API Gateway CORS, then redeploy the stack.
- Git: initialise the repo if needed. Tag the current state `v1-before`, with GuardEnabled=false (no domain checks, no MFA, email-only reset).
- Deploy v1-before, run attack_replay.py against it, and save the "before" results table.
- Give me the live URL and the results, then STOP. Do not build v2 until I tell you.
- Ask me before anything that costs money beyond free tier.

---

## PROMPT 4 — Well-Architected review (use between v1 and v2)

Use the Well-Architected Review skill of Agent Toolkit to review this project. Review the deployed domainguard-v1 stack across all six pillars. Save the full findings to WAR-REVIEW.md with severity, affected resource and recommended fix. Do not change anything yet. Show me the findings summary.

---

## PROMPT 5 — Build and deploy v2-after

The Well-Architected review is done. Read WAR-REVIEW.md. Now build `v2-after`.

- Apply every High and Medium finding that is relevant to this project (fix in template.yaml and code). List anything you skip and why.
- Deploy stack domainguard-v2 with GuardEnabled=true (domain checks on, MFA optional, fail-closed). Point a second Amplify branch or app at the v2 API and Cognito pool, and update callbacks and CORS.
- Tag the repo `v2-after`.
- Re-run attack_replay.py against v2. Produce the before vs after table: takeovers succeeded, time to detect, false alarms (200 stable domains).
- Test every endpoint with a sample request and confirm the dashboard shows the blocked events.
- Give me both live URLs (v1-before and v2-after) and the table.

---

## PROMPT 6 — Docs and submission

Write the final documents in the repo root:
- README.md: what DomainGuard is, architecture diagram (Mermaid), setup, deploy steps, env vars, how to run attack_replay.py and tests.
- WRITEUP.md: for the hackathon judges. Problem (expired-domain takeover), how the agent's Well-Architected review changed the design, the before vs after table, what findings were fixed (with resource names), and live URLs for v1 and v2.
- Include a short "Cost and cleanup" section and a `cleanup.sh` that deletes both stacks and the Amplify apps.

Show me both files when done.
