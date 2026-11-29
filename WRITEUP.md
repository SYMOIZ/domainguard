# DomainGuard: Let the Agent Review You

## The problem

Apps verify an email address once and trust it forever. Companies don't live forever.
When a startup shuts down, its domain eventually expires and goes back on the market. Whoever
buys it can recreate every old mailbox (`ali@acme-labs.io`) and then:

* click **Forgot password** on every SaaS Ali used: the reset lands in the attacker's inbox;
* **Sign in with Google** from a fresh Google Workspace on the same domain;
* read payslips, tax forms, customer data and private messages.

In January 2025 Dylan Ayrey (Truffle Security) showed this working against real services and
found 100,000+ failed-startup domains for sale. PyPI later unverified 1,800+ emails on expired
domains. Nothing in a normal auth stack notices.

## What we built

DomainGuard fingerprints each user's email domain from public RDAP and DNS data: registration
date, expiry, registry status, registrar, nameservers and mail servers. It re-checks the domain
every day and at every reset or sign-in, and it refuses email-based recovery when:

* the domain was **registered again** (registration date changed, or it is newer than the
  user's sign-up date): **Block**;
* the domain is **dying or gone** (redemption, pending delete, not registered at all): **Freeze**;
* it can't be checked and there's no recent good result: **Unknown**, which fails closed.

On Block, Freeze or Unknown no email is sent, the address is marked unverified, every session
is revoked, and the user steps up with an authenticator app instead.

## How the agent's review changed the design

An AI agent built the first version from the design files: serverless, with 8 Lambdas,
API Gateway, DynamoDB, SQS and EventBridge. It then ran a full **AWS Well-Architected review**
against the live framework: 261 best practices across Cloud Foundations and the six pillars.
The review found 4 High findings and 45 Medium rows ([docs/WELL-ARCHITECTED.md](docs/WELL-ARCHITECTED.md)).
These are the changes it drove:

| Review finding | What changed |
|---|---|
| **SEC03-BP01 (High)**: anyone could self-register and read every watched domain and every user's email on the dashboard | Dashboard data is scoped per company. Admins (an `ADMIN_EMAILS` list or the Cognito `admins` group) see everything; everyone else sees only their own domain, and other domains return 403. Covered by tests and the live test. |
| **Reset bypass**: attackers could call Cognito `ForgotPassword` directly and skip the app | The app client is now **confidential**; only the API (holding the secret) can start a reset or sign-in, so every path goes through the guard. The replay proves the direct route is refused. |
| **REL05-BP01**: fail-closed on flaky registries blocked healthy domains (64 of 200 at first: rdap.org rate limits) | Registry RDAP servers are queried directly via the IANA bootstrap. TLDs with no official RDAP use DNS-only. A DNS SERVFAIL retries over DNS-over-HTTPS instead of meaning "not registered". A Safe result under 24 h old survives a transient error (Block never relaxes). Result: **0 blocking false alarms** on 200 real domains. |
| **SEC07-BP02**: email addresses in logs | Masked (`a***@acme-labs.io`). |
| **SEC09-BP02**: no security headers on the website | HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy on the site and the API. |
| **SEC05-BP03/04**: unauthenticated endpoints with only a stage-wide throttle | Per-IP and global rate limits on the checker, sign-up, sign-in, reset and key routes. |
| **SEC08-BP04**: Lambda roles with delete/scan they didn't need | One narrowly scoped role policy: only the Cognito admin actions needed, on one user pool. The database role owns only its own database. |
| **SEC02-BP05**: one shared, never-rotated demo API key | Per-user API keys, stored as SHA-256 hashes, shown once, revocable, with last-used time. |
| **FND04-BP06 / REL09**: no backups beyond PITR | Nightly `pg_dump` backups kept for 7 days; Cognito pool deletion protection on. |
| **COST / sustainability**: 8 functions, 3 tables, a queue, an API and alarms for a demo-scale workload | Everything consolidated into **one container on an EC2 host that was already running**, plus one Cognito pool. The serverless stacks and the hosting app were deleted. Extra cost: effectively $0. |

Skipped, and why:

* **Account-level findings** are the account owner's call, not the workload's: a root access key, no CloudTrail trail, and the workload running in the Organizations management account (H2, H3, H4). They were handed to the owner with exact steps.
* **WAF, CloudWatch alarms and an SNS subscriber** were left out because the owner asked for no new paid infrastructure. Rate limiting and host-level logs cover the demo; WAF is the first add-on for production.

## Before vs after

| Measured by the attack replay | Before (guard off) | After (guard on) |
|---|---|---|
| Takeovers succeeded (20 expired-domain cases × 3 routes) | **20 of 20** | **0 of 20** |
| Time to detect | never | **0.36 s** at the first reset or sign-in; the daily sweep flagged 20/20 in one run |
| False alarms on 200 long-established real domains | 0 (nothing is checked) | **0 blocking**; 5 Watch (they really do expire within 30 days) |

The first serverless "before" deployment measured the same 20 of 20.

A real-world check against the owner's own domains: `sapcotechnology.com` (expired, no longer
registered) is reported **Freeze** with *"Anyone can buy it today and receive its email."*
`sapcotechnologies.com` is Safe on its own, and **Block** when given a `knownSince` date earlier
than its 2017 registration.

## Verified end to end, live

* **Sign-up:** a real verification email (OTP) arrives; a wrong code is rejected; you can't sign in before confirming.
* **Sign-in:** wrong password rejected; sessions renew with the refresh token.
* **Password reset by email:** the code arrives, the new password works, the old one stops working.
* **Authenticator (TOTP):** enrolment works; sign-in then requires the code; a wrong code is rejected.
* **API keys:** created, used, show last-used time, revoked.
* **SDKs:** Node and Python both return Freeze for the expired domain, Skipped for gmail.com and Block with `knownSince`; a wrong key gives a 403 error.
* **Dashboard scoping:** a member cannot read another company's domain.
* **75 unit tests.**

## Live

* **Web app:** https://d1g7b71o0m6jbk.cloudfront.net
* **API health:** `GET /api/health`
