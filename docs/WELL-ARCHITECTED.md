# Well-Architected review: public summary

An AI agent reviewed DomainGuard against the **live AWS Well-Architected Framework** (fetched
from `docs.aws.amazon.com` at review time):

* **Scope:** 7 areas (Cloud Foundations plus the six pillars), 57 questions and 261 best practices, each assessed with evidence from the code, the infrastructure templates and read-only checks of the account.
* **Statuses:** 70 Implemented, 86 Partially Implemented, 34 Not Implemented, 50 Not Applicable, 21 Cannot Determine.
* **Risk levels:** 0 Critical, 6 High (4 distinct findings), 45 Medium, 69 Low.
* **Overall maturity:** 3 out of 5.

The full report, with file and line evidence for all 261 best practices, is kept private
because it describes unremediated account-level gaps.

## Pillar scorecard (at review time)

| Pillar | Score | Key strength | Key gap (at review) |
|---|---|---|---|
| Cloud Foundations | 2 | Consistent tagging, cost allocation | Account-level controls (owner action) |
| Operational excellence | 2 | Tracing, structured logs, tests, attack replay | No CI/CD; alarms not routed |
| Security | 3 | Encryption everywhere, no secrets in code, fail-closed guard | Dashboard data visible to any self-registered user |
| Reliability | 3 | Timeouts, bounded retries, dead-letter queue, backups | Fail-closed tripped on flaky registries |
| Performance efficiency | 4 | Purpose-built data store, caching for 5 s triggers | No latency KPI |
| Cost optimization | 4 | Pay-per-use, Graviton, retention | No project budget |
| Sustainability | 4 | No idle compute | No efficiency KPI |

## High findings and status

| # | Finding | Best practice | Status |
|---|---|---|---|
| H1 | Any self-registered user could read every watched domain and user email | SEC03-BP01 | **Fixed**: per-company scoping, admins only see all; tested |
| H2 | Long-lived account credentials used for deployment | FND02-BP01/BP08, SEC02-BP02 | Handed to the account owner |
| H3 | No durable audit trail of API activity | FND05-BP03 | Handed to the account owner |
| H4 | Workload in the Organizations management account | SEC01-BP01 | Handed to the account owner |

## Medium findings fixed in v2

* **REL05-BP01:** fail-closed tuning. 0 blocking false alarms on 200 real domains, down from 64.
* **SEC07-BP02:** emails masked in logs.
* **SEC09-BP02:** security headers on the site and API.
* **SEC05-BP04:** per-IP and global rate limits.
* **SEC08-BP04:** least-privilege, pool-scoped host role; the DB role owns only its own database.
* **SEC02-BP05:** per-user hashed, revocable API keys.
* **FND04-BP06:** nightly database backups; Cognito deletion protection.
* **OPS / COST:** the serverless sprawl was consolidated onto an existing host. No Lambda concurrency quota to manage (FND04-BP05 and REL01 no longer apply).
* **Reset bypass:** a confidential Cognito client stops direct `ForgotPassword` calls that skip the guard.

Deferred: WAF, CloudWatch alarm routing and CI/CD. They are the first steps before onboarding real customers.
