# Keyward — multi-project licensing & authentication platform

A self-hosted licensing platform: one dashboard for every project, license key, reseller, staff member and security event, plus a signed authentication API your applications talk to.

- **Backend:** Node.js (Express 5), SQLite via the built-in `node:sqlite`, Argon2id + Ed25519 from `node:crypto`
- **Frontend:** dependency-free ES modules (no build step), strict Content-Security-Policy
- **Requires:** Node.js 24.7 or newer

## Quick start

```powershell
npm install
npm run setup      # creates .env with freshly generated secrets
npm start          # http://localhost:3000
```

Open `http://localhost:3000/#/setup`, paste `SETUP_TOKEN` from `.env`, and create the first owner account. The setup screen is permanently disabled once an owner exists.

> Back up `DATA_ENCRYPTION_KEY` and `HMAC_PEPPER` from `.env`. Without them the database (and its backups) cannot be read.

### Preview with sample data

```powershell
npm run seed:demo  # builds data/demo.db (never touches the real database)
npm run demo       # http://localhost:3100 — sign-in details are in data/demo-credentials.txt
```

### Tests

```powershell
npm test           # 91 API, permission, security, payment, Discord bot, owner-login and hardening tests
npm run audit:deps # dependency vulnerability check
```

## What is where

| Path | Purpose |
| --- | --- |
| `server/migrations/` | SQL schema (30 tables, foreign keys, constraints, append-only triggers) |
| `server/routes/client.js` | Client authentication API (`/api/v1/client/*`) |
| `server/routes/serverapi.js` | Server-to-server key management API (`/api/v1/server/*`) |
| `server/routes/*.js` | Dashboard API (session cookie + CSRF) |
| `server/services/` | Keys, payments, events/audit, webhooks, security monitoring, backups |
| `public/` | Dashboard single-page app |
| `sdk/node`, `sdk/python` | Client SDKs (both verified against the running server) |
| `sdk/cpp` | Windows x64 (C++) client SDK — two drop-in files, embedded Ed25519 verification, automatic HWID, hardening |
| `scripts/` | Setup, emergency owner recovery, backup / restore, demo data |
| `tests/` | Automated tests |

## Roles

| | Owner | Reseller | Staff |
| --- | --- | --- | --- |
| Projects, credentials, pricing, platform settings | ✔ | – | – |
| Keys | all | only their own (buy, delete, reset HWID — per-project switches) | view; other actions only when granted |
| Staff | all accounts | their own staff | – |
| Requests | review owner-staff requests, oversight of all | review their staff's requests | submit |
| Balance, deposits, ledger | all resellers | their own | – |
| Discord webhook | platform-wide events | own events only | never |
| Security events, global audit log | ✔ | own tenant's audit entries | own actions (or key activity if granted) |

Every rule above is enforced in the backend; the UI only hides what the server would refuse anyway.

## Discord

Both are optional and configured per account under **Settings**.

**Webhook alerts** (Settings → Discord webhook): paste a channel webhook URL. Owners receive platform-wide events (keys, members, permissions, payments, every security alert); resellers receive only events about their own keys, staff and account.

**Bot** (Settings → Discord bot): an owner or reseller connects *their own* bot.

1. Create an application at <https://discord.com/developers/applications>, open **Bot**, press **Reset Token** and copy it. No privileged intents are needed.
2. Paste the token in the dashboard and press **Connect bot**, then **Invite to a server**.
3. Press **Link my Discord** and run the `/link code:…` command it shows.

Every command runs as the linked dashboard account through the same code paths as the dashboard, so the rules are identical: a reseller's `/gen` buys a package from their balance, a reseller cannot ban or extend, staff keep only the permissions they were granted, and nobody sees another tenant's keys. Replies are private to the person who ran the command. Per-command and per-day key limits cap what a linked Discord account can spend, and everything is logged ("<user> via Discord" in the audit log).

Commands: `/link`, `/unlink`, `/help`, `/balance`, `/packages`, `/gen`, `/key info|reset-hwid|pause|resume|ban|unban|extend`, `/stats`. Deleting and permanently revoking keys is deliberately dashboard-only.

The bot holds an outbound connection to Discord, so it works without a public URL (including on localhost) while the server is running.

## Owner login security

- **Every owner signs in with password + two-factor — no exemptions.** An owner who has not enrolled an authenticator gets a session that can do exactly one thing: enrol. Owners cannot switch two-factor off; they can replace the authenticator (the old one keeps working until the new one is verified).
- **Every owner login attempt is recorded** — success or failure, primary owner included — in `owner_security_events`, an append-only table (database triggers), and mirrored into the hash-chained audit log. Each record has the account, result, timestamp, observed IP (encrypted at rest), browser, device, session, 2FA outcome, failure reason and indicators (unfamiliar IP / device / location, repeated failures).
- **Every attempt is sent to the primary owner's private Discord webhook** (Settings → Discord webhook on the first owner account). Other owners' webhooks, resellers and staff never receive these alerts. The alert is queued only after the event is stored; if Discord is down it is retried for roughly half a day, and missed alerts are re-sent when the webhook is repaired or first configured.
- Also alerted: wrong 2FA codes, a correct password whose 2FA step was never completed (reported when the challenge expires, 5 minutes by default), repeated failures, failed re-authentication, password changes / resets / recovery requests, 2FA changes, session revocations, attempts to create an owner or replay first-run setup, a non-owner calling an owner-only API, changes to security settings, and changes to the alert webhook itself (the *old* channel is told before it goes quiet).
- **Security → Owner login activity** shows all of it: filter by result, owner or indicators, search by exact IP, review active and revoked owner sessions, revoke one, sign out all other sessions, or require everyone to re-authenticate.
- The *primary owner* is the first owner account. Other owners cannot suspend, remove or reset two-factor on it.

Things to know:

- The IP is what the server observes. Behind a reverse proxy set `TRUST_PROXY`, otherwise every login appears to come from the proxy. On your own PC it will be `127.0.0.1`.
- **Approximate location** is shown only when a source exists: local addresses are labelled, Cloudflare / Vercel / CloudFront country headers are used behind a trusted proxy, and `GEOIP_LOOKUP_URL` enables an optional lookup service (which then sees those IPs). With none of these, alerts say "Location: Unavailable".
- "Unfamiliar device" is based on a first-party cookie, so a private window or cleared cookies counts as a new device. These indicators are signals to investigate, not proof.
- Owner login records keep their (encrypted) IP addresses indefinitely because the log is append-only; the general IP retention setting does not purge them.
- Attempts with a username that matches no account cannot be attributed to an owner and are not alerted as owner logins.

## Platform hardening

| | What it does | Configure |
| --- | --- | --- |
| **CORS** | Middleware that runs before routing: answers `OPTIONS` preflights itself and stamps CORS headers on every response (errors, 404s and static files included) for allowlisted origins. Exact origins or one-level wildcards (`https://*.example.com`); `*` and `null` are refused at startup; `Vary: Origin` always; credentials are never allowed cross-origin. | `CORS_ALLOWED_ORIGINS` (empty = same-origin only) |
| **Rate limiting** | With Redis: one Lua script does `INCR` + `PEXPIRE` atomically (and repairs a counter that has no TTL), shared by all instances. If Redis is down, slow (200 ms timeout) or disconnected the service keeps answering and falls back to the in-memory limiter instead of dropping protection. | `REDIS_URL` (empty = in-memory) |
| **JWT keyring** | The session cookie is an HS256 JWT with a `kid` header. Several secrets are loaded; the first signs, all verify (by `kid`, or by trying each key when it is missing). Sessions signed by an older key are re-issued under the active key on next use. The token wraps a server-side session id, so logout and revocation still take effect immediately. Algorithm is pinned; `exp`, issuer and audience are checked. | `JWT_KEYS`, `npm run jwt:rotate` |
| **Argon2id** | 256 MiB memory, 4 iterations, 4 threads. Production refuses to start with anything lower. Hashing is queued (2 at a time by default) so a burst of logins cannot exhaust RAM; older, weaker hashes are upgraded automatically at the next successful sign-in. | `ARGON2_*` |

Rotating session-signing keys:

```powershell
npm run jwt:rotate                    # add a new signing key; older keys keep verifying
npm run jwt:rotate -- --list
npm run jwt:rotate -- --retire <kid>  # after your session lifetime has passed
```

Restart the server after rotating. The current state of all four is shown under Security → Platform security → Deployment checks.

Sizing note: every password check needs 256 MiB of RAM while it runs (about half a second). With the default of two at a time, allow roughly 600 MiB of headroom on the server.

## Going to production

1. Put the app behind a TLS-terminating reverse proxy (Caddy, nginx, Cloudflare) and set in `.env`:
   `NODE_ENV=production`, `BASE_URL=https://your.domain`, `TRUST_PROXY=1`. HTTPS redirect, HSTS and `Secure`/`__Host-` cookies switch on automatically.
2. Configure SMTP (`SMTP_HOST`, …) so invitations, verification and password-reset emails are delivered. Email verification becomes mandatory once SMTP is set.
3. Payments: set `PAYMENT_PROVIDER=nowpayments`, `NOWPAYMENTS_API_KEY`, `NOWPAYMENTS_IPN_SECRET`, and point the provider's IPN/callback URL at `https://your.domain/api/payments/callback/nowpayments`. The `mock` provider refuses to start in production.
4. Set up the primary owner's Discord webhook (Settings → Discord webhook) so owner login alerts are delivered. Two-factor for owners is enforced automatically.
5. Keep `data/backups/` (encrypted) copied off the machine. Restore with `npm run backup:restore -- <file.db.enc> <out.db>`.
6. Run the process under a non-admin account and restrict `.env` and `data/` to that account.

### Emergency access

If every owner is locked out, someone with shell access to the server runs:

```powershell
npm run owner:recover -- owner@example.com
```

It prints a one-hour password-reset link, clears that owner's 2FA, signs out their sessions, and records the event in the audit log.

## Security design (short version)

- **Passwords:** Argon2id (256 MiB, 4 passes, 4 threads). Lockout + per-IP rate limits, TOTP two-factor with single-use recovery codes, session listing/revocation, new-network sign-in alerts.
- **Sessions:** a keyring-signed JWT cookie wrapping a random server-side session id (stored only as a SHA-256 hash, so sessions stay revocable); `HttpOnly`, `SameSite=Strict` cookies; per-session CSRF token + origin check; sensitive actions need password re-entry ("sudo").
- **Client API:** the client holds only public values (app ID + Ed25519 public key). Requests carry a timestamp and single-use nonce; responses are signed and echo the nonce. All licence, expiry, HWID and ban decisions are made server-side.
- **Data at rest:** license keys, webhook URLs, TOTP secrets, HWIDs, IPs and signing keys are AES-256-GCM encrypted; lookups use keyed hashes. IP data is purged after a configurable retention period.
- **Integrity:** the audit log is append-only (database triggers) and hash-chained; the financial ledger is immutable. Balance changes and key operations run in transactions.
- **Payments:** balances are credited only from a signature-verified provider callback that is re-confirmed via the provider API, exactly once (replays are no-ops).
- **Monitoring:** replayed nonces, bad timestamps, out-of-order calls, unknown app IDs, unsupported versions, unrecognised integrity hashes, HWID mismatches, token reuse and repeated failures raise owner-only security events (in-app + Discord).

Client-side integrity signals can be spoofed by a modified client, so they are reported as indicators, not proof. No client-side protection is unbreakable; the platform's guarantee is that a patched client still cannot obtain a valid signed server response.

## Known limitations

- Single-process design (SQLite + in-memory rate-limit counters). For multiple instances, move to PostgreSQL and a shared rate-limit store.
- Redis rate limiting was tested against an in-process stand-in that runs the script's semantics, not a real Redis server (none was available here). Point `REDIS_URL` at a real instance and check Security → Platform security shows "Redis (shared)".
- The NOWPayments integration follows their documented API and IPN signature scheme but has only been exercised against the built-in mock provider — run a small real deposit before relying on it.
- The Discord bot was tested against a simulated Discord (protocol-level fakes), not the live service — connect a real bot and run `/help` to confirm.
- The C# snippet in Developer Docs is a reference implementation and was not compiled here. The Node and Python SDKs were run against the server. The C++ SDK (`sdk/cpp`) compiles clean under MSVC 2022 and its Ed25519/JSON core is self-tested against the server's signing scheme, but it has not yet been run end-to-end against a live server.
