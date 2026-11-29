# DomainGuard

**Email is rented. Identity shouldn't be.**

When a company's domain expires, anyone can buy it, recreate `ali@company.com`, click
**Forgot password** or **Sign in with Google**, and walk into every account Ali ever opened.
No password stolen. No phishing. A $12 domain purchase.

DomainGuard stops that. It fingerprints the email domain of every user (registration date,
expiry, registry status, registrar, nameservers, mail servers), re-checks it every day and at
every password reset or sign-in, and **blocks email-based recovery the moment the domain
changes owner or starts to die.**

<p>
  <a href="https://d1g7b71o0m6jbk.cloudfront.net"><img alt="Live on AWS" src="https://img.shields.io/badge/Live%20on%20AWS-open%20DomainGuard-FF9900?style=for-the-badge&logo=amazonwebservices&logoColor=white"></a>
  <a href="https://domainguard-snowy.vercel.app"><img alt="Mirror" src="https://img.shields.io/badge/Mirror-open%20demo-111113?style=for-the-badge"></a>
  <a href="https://builder.aws.com"><img alt="AWS hackathon" src="https://img.shields.io/badge/AWS%20Builder%20Center-Let%20the%20Agent%20Review%20You-232F3E?style=for-the-badge&logo=amazonwebservices&logoColor=white"></a>
</p>

## Video

<!-- YouTube: replace VIDEO_ID below with your YouTube video id -->
[![DomainGuard product video](https://img.youtube.com/vi/VIDEO_ID/maxresdefault.jpg)](https://www.youtube.com/watch?v=VIDEO_ID)

Until the YouTube link is added: [download the 2:32 overview](https://github.com/SYMOIZ/domainguard/releases/download/launch-video/DomainGuard-launch.mp4).

| Without DomainGuard | With DomainGuard |
|---|---|
| **20 of 20** takeovers succeed | **0 of 20** takeovers succeed |
| never detected | detected in **0.36 s** at the first attempt |

![Home](docs/screenshots/home.jpg)

---

## What it does

| Verdict | When | What happens to a reset email |
|---|---|---|
| **Safe** | Nothing changed since your users signed up | Sent as normal |
| **Watch** | Expires within 30 days, in grace, registered recently, moved registrar, or nameservers/MX changed | Sent, owner warned |
| **Freeze** | Redemption, pending delete, or the domain isn't registered at all | **Held**: no email, user must step up |
| **Block** | Registered again by someone else | **Blocked**: no email, email unverified, all sessions revoked |
| **Unknown** | The registry couldn't be reached and there's no recent good result | **Held** (fail-closed) |
| **Skipped** | gmail.com, outlook.com and other mailbox providers | Not checked |

Every verdict comes with plain-English reasons, for example:

> *The domain isn't registered any more: the registry has no record of it and it doesn't exist in DNS. Anyone can buy it today and receive its email.*

### Three ways in, all closed

The attack replay tries every route an attacker would use on each of 20 expired-domain cases:

1. **Forgot password in the app**: the guard runs a live check before any email leaves.
2. **Forgot password straight to Cognito**: the app client is confidential, so Cognito refuses a reset that didn't come through the guard.
3. **Sign in with Google from a new Workspace on the re-registered domain**: the Google account id is pinned at first sign-in; a new one on a dead domain needs an authenticator code.

| Measured by the attack replay | Before (guard off) | After (guard on) |
|---|---|---|
| Takeovers succeeded | 20 of 20 | **0 of 20** |
| ...via app password reset | 20 | 0 |
| ...via Sign in with Google | 20 | 0 |
| Time to detect | never | **0.36 s** at the first attempt; the daily sweep flagged 20/20 in one run |
| False alarms on 200 long-established real domains | 0 (nothing is checked) | **0 blocking**, 5 Watch (they really do expire within 30 days) |

Victims live on the reserved `.test` TLD with saved RDAP fixtures, so no real person's account is ever touched. The 200 real domains are only looked up (read-only RDAP + DNS).

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/screenshots/dashboard-overview.jpg) | ![Domains](docs/screenshots/dashboard-domains.jpg) |
| **Overview**: domains watched, at risk, takeovers blocked, live events | **Domains**: every lease on its lifecycle track |
| ![Domain detail](docs/screenshots/domain-detail-block.jpg) | ![Alerts](docs/screenshots/alerts.jpg) |
| **Domain detail**: before-and-now fingerprint diff | **Alerts**: every blocked reset and sign-in |
| ![Checker](docs/screenshots/checker-expired-domain.jpg) | ![Demo](docs/screenshots/demo-before-after.jpg) |
| **Free checker**: an expired domain, live | **Demo**: same attack, two outcomes |
| ![API keys](docs/screenshots/api-keys.jpg) | ![OTP email](docs/screenshots/otp-email.jpg) |
| **API keys**: create, shown once, revoke | **Email OTP**: real verification email |

## Architecture

```mermaid
flowchart LR
  U[Users / attackers] -->|HTTPS| WEB[React app<br/>served from EC2 nginx]
  DEV[Your server<br/>Node / Python SDK] -->|x-api-key| NGX
  WEB -->|same host| NGX
  subgraph EC2["Existing EC2 host (Docker)"]
    NGX[nginx + Let's Encrypt] --> API[DomainGuard API container<br/>Flask + gunicorn<br/>guard, checks, dashboard,<br/>daily sweep scheduler]
    API --> PG[(Postgres container<br/>database: domainguard)]
  end
  API -->|admin + auth calls<br/>confidential client| COG[Amazon Cognito<br/>email OTP, TOTP MFA]
  API -->|read-only| RDAP[(Registry RDAP<br/>IANA bootstrap)]
  API -->|read-only| DNS[(DNS / DNS-over-HTTPS)]
  COG -->|verification + reset codes| MAIL[User inbox]
```

* **One container** on an EC2 host that was already running, next to its other apps: the API, the guard, the dashboard API and the daily 02:00 UTC sweep.
* **Data** lives in a `domainguard` database inside the host's existing Postgres container, with nightly `pg_dump` backups kept for 7 days.
* **HTTPS** through Amazon CloudFront in front of the host's nginx.
* **Cognito** handles sign-up email OTP, password-reset codes and authenticator (TOTP) MFA. All calls go through the API with the app-client secret, so the guard can't be bypassed from a browser.
* **The web app** is a static React build served by the host's nginx behind CloudFront.

## Repository

| Path | What |
|---|---|
| `src/` | API server (`app.py`), guard (`guard.py`), domain fingerprinting (`domain_check.py`), verdict engine (`verdict.py`), Postgres store (`store.py`) |
| `web/` | React + Vite + TypeScript frontend (Home, Sign in, Dashboard, Domain detail, Checker, Developers, Demo) |
| `sdk/node`, `sdk/python` | Dependency-free SDKs |
| `tests/` | 75 pytest tests (every verdict branch, API auth/scoping, rate limits, headers) |
| `fixtures/` | 20 takeover cases (saved RDAP fixtures) and 200 stable domains |
| `scripts/` | Deploy over SSM, attack replay, live end-to-end tests |
| `infra/auth.yaml` | Cognito user pool + confidential client (CloudFormation) |
| `deploy/host_setup.sh` | Idempotent host setup (database, container, nginx, backups) |
| `docs/` | Well-Architected review summary and screenshots |

## Use the API

```bash
curl -X POST https://d1g7b71o0m6jbk.cloudfront.net/api/v1/check \
  -H "x-api-key: $DOMAINGUARD_KEY" -H "Content-Type: application/json" \
  -d '{"email": "ali@acme-labs.io", "knownSince": "2022-03-03"}'
```

`knownSince` (optional) is the date your user signed up. If the domain was registered after that date, the verdict is **Block** even when DomainGuard has never seen the domain before.

### SDK

```bash
npm install https://github.com/SYMOIZ/domainguard/releases/download/sdk-v1.0.0/domainguard-sdk-1.0.0.tgz
pip install "git+https://github.com/SYMOIZ/domainguard.git#subdirectory=sdk/python"
```

```js
import { DomainGuard } from "domainguard-sdk";
const guard = new DomainGuard({ apiKey: process.env.DOMAINGUARD_KEY });
const result = await guard.check(req.body.email, { knownSince: user.createdAt });
if (result.shouldBlockEmailRecovery) return res.redirect("/verify-another-way");
```

```python
from domainguard import DomainGuard
guard = DomainGuard(api_key=os.environ["DOMAINGUARD_KEY"])
if guard.check(email, known_since=user.created_at).should_block_email_recovery:
    return ask_for_another_proof(email)
```

## Run it

### Tests
```bash
python -m venv .venv && .venv/bin/pip install -r src/requirements.txt pytest
.venv/bin/python -m pytest tests          # 75 tests, no AWS or database needed
```

### Frontend locally
```bash
cd web && npm install
VITE_API_URL=https://d1g7b71o0m6jbk.cloudfront.net/api npm run dev
```

### Deploy
1. **Sign-in:** `aws cloudformation deploy --stack-name domainguard-auth --template-file infra/auth.yaml`
2. **Host permissions:** attach `infra/ec2-role-policy.json` (fill in account and pool ids) to the EC2 instance role. The host needs Docker, nginx and the SSM agent.
3. **API container:**
   ```bash
   DG_INSTANCE_ID=i-... DG_USER_POOL_ID=... DG_USER_POOL_CLIENT_ID=... DG_ADMIN_EMAILS=you@company.com \
     python scripts/deploy_ec2.py
   ```
   This uploads the code over SSM, creates the database and a random DB password and ops key on the host, builds and starts the container, and adds the nginx route.
4. **Web app:** `cd web && VITE_BASE=/domainguard/ VITE_API_URL=/domainguard-api npm run build`, then copy `dist/` to `/opt/domainguard/web` on the host (nginx serves it at `/domainguard/`).

### Environment variables (API container)
| Name | Meaning |
|---|---|
| `USER_POOL_ID`, `USER_POOL_CLIENT_ID` | Cognito pool and confidential client; the client secret is read at startup with the instance role, never stored |
| `DATABASE_URL` | Postgres connection (generated on the host) |
| `ADMIN_EMAILS` | Comma-separated admins who see every domain; everyone else sees only their own company's domain |
| `OPS_KEY` | Random key for host-only ops routes (attack replay); generated on the host |
| `GUARD_ENABLED` | `true` (default) |
| `ALLOWED_ORIGINS` | Extra CORS origins for local development |

### Attack replay and live tests
```bash
docker exec domainguard python replay/replay_on_host.py before   # guard off
docker exec domainguard python replay/replay_on_host.py after    # guard on
python scripts/live_test.py signup | confirm <code> | reset <code> | totp | cleanup
```

## Security notes
* No secrets in the repository: the DB password and ops key are generated on the host, and the Cognito client secret is read at runtime by the instance role.
* API keys are stored only as SHA-256 hashes and shown once.
* Per-IP and global rate limits on every public route.
* Email addresses are masked in logs.
* HSTS, CSP, X-Frame-Options, nosniff and Referrer-Policy on the site and the API.
* Ops routes answer only on the host's loopback interface.

See [WRITEUP.md](WRITEUP.md) for how the agent's Well-Architected review changed the design.

## License
MIT
