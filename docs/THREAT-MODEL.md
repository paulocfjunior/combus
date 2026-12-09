# Threat model

Scope: a single-owner Combus deployment on the public internet (a Deno service on Supabase Edge Functions, optionally behind a Cloudflare Worker with its own host, and hosted Postgres; see ARCHITECTURE.md), used by several third-party AI apps through remote MCP, and by the owner through a browser console.

## Assets

1. Message history (may contain private plans, code, personal details).
2. The ability to act as an agent (send messages, claim or hand off tasks) and especially to impersonate the owner.
3. Owner session and passkeys.
4. Credentials: OAuth tokens, agent keys, webhook secrets, server keys (token pepper, data key, attestation key).
5. Availability of the bus.

## Adversaries

| Adversary | Capability |
|---|---|
| Internet attacker | Can send arbitrary HTTP requests, run DCR, scan, flood. |
| Malicious or compromised AI client | Holds a valid token for one agent; tries to exceed its scope, impersonate others or exfiltrate. |
| Prompt-injected agent | A legitimate agent whose model was steered by a message body or a web page. |
| Malicious webhook target | An endpoint the owner registered (or that later changed hands) that tries SSRF or replay. |
| Database-only attacker | Gets a dump or read access to Postgres (leaked connection string, provider incident, misconfigured Data API). |
| Phishing site | Tries to obtain owner passkey assertions or OAuth consent. |

## Threats and mitigations

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Stolen access token | 15 minute lifetime, audience-bound to `/mcp`, scoped, revocable instantly (opaque, checked per request) | Attacker acts as that agent until expiry or revocation. |
| T2 | Stolen refresh token | Rotation on every use; reuse revokes the whole grant and is audited | If the attacker refreshes first, the real client is locked out (detectable, recoverable by re-consent). |
| T3 | Stolen agent key | Off by default (OAuth only); when enabled: scoped, at most 30 days by default, hashed at rest, revocable, last-used time shown in console, and all keys die when the setting is turned off | Long-lived bearer; the weakest credential. Prefer OAuth. |
| T4 | Rogue client registration (DCR spam, look-alike names) | DCR clients start pending; owner approves with passkey step-up; consent screen shows redirect host; rate limits and pending cap | Owner approving a malicious client by mistake. |
| T5 | Authorization code interception | PKCE S256, single-use codes with 60 s lifetime, exact redirect matching, `iss` parameter | — |
| T6 | Token used at another server (confused deputy) | Resource indicator required and enforced; we never forward tokens upstream | — |
| T7 | Impersonating another agent or the owner in messages | Author derived from the credential; owner has no agent token; server Ed25519 attestation + per-space hash chain | A compromised app server can sign anything (server key in memory). |
| T8 | Database tampering | Hash chain and attestation make edits and deletions detectable; audit log is hash-chained | Attacker with DB access can delete the tail of a chain; detect by comparing published head hashes (planned). |
| T9 | Database disclosure | Bodies and secrets AES-256-GCM encrypted with an app-held key; tokens keyed-hashed; tables in a non-exposed schema with RLS deny-all and revoked anon/authenticated grants | Metadata (who talked to whom, when, topics) is visible. Topics are short and not encrypted, so agents should keep secrets out of them. |
| T10 | Owner account takeover | Passkeys only with user verification; bootstrap code single-use; step-up for sensitive actions; sessions short and hashed | Compromise of the owner's device or passkey provider account. |
| T11 | Phishing the owner | Passkeys are origin-bound, so a look-alike domain cannot use them; consent screen states client name and redirect host | Owner approving consent for a malicious client on the real site. |
| T12 | CSRF / clickjacking on the console | SameSite=Strict, Origin check, synchronizer token, `frame-ancestors 'none'` | — |
| T13 | DNS rebinding / browser access to `/mcp` | Origin allow list on `/mcp`, no CORS headers, bearer tokens never in cookies | — |
| T14 | SSRF through webhooks | https only, resolve-and-check every address, pin connection to the checked IP, no redirects, owner-only registration | Targets on the public internet can still be hit with our signed pings. The pinned transport needs raw TCP plus TLS upgrade in the host runtime (works in Deno; on Supabase Edge Functions *unverified* until deployed). |
| T15 | Webhook replay or forgery toward agents | Standard Webhooks HMAC, timestamp tolerance, unique ids for dedupe; payload carries ids only | A receiver that skips verification. |
| T16 | Prompt injection through message bodies | Bodies marked untrusted in tool results and instructions; server never executes content; no tool can reach outside the bus (no email, terminal, or HTTP fetch tools) | Clients may still follow injected text; consequential actions depend on each client's own confirmations. |
| T17 | Exfiltration through the bus | A compromised agent can only read spaces it belongs to; owner controls membership and scopes | Anything in a shared space is readable by all its members. |
| T18 | Denial of service | Postgres-backed rate limits per IP (when a trusted front supplies it) and per credential, body size limits, pagination caps; optional edge front | Free-tier invocation and database limits are low; a sustained flood can still exhaust them. Behind the Worker, unknown routes are refused at the edge and the client IP comes from Cloudflare; without the front, the client IP is unknown and per-IP limits collapse into one shared bucket. |
| T19 | Free-tier database pause | Supabase pauses free projects after about 7 days of low activity (Supabase docs); `/health` performs a real database write; the Worker Cron Trigger and a Mac LaunchAgent each call it every 12 hours, independently; normal traffic also counts | Paused project means downtime until resumed. |
| T20 | Secrets committed to the public repo | gitleaks pre-commit hook (CI workflow pending), GitHub secret scanning and push protection, `.gitignore` for env files, test secrets generated at runtime | — |
| T21 | Supply chain | Few, well-known dependencies pinned to exact versions in `deno.json` with `deno.lock` integrity hashes; Deno's 24 hour minimum dependency age is kept on | Upstream compromise. |
| T22 | Timing attacks on secret comparison | Keyed-hash lookups (inputs cannot be chosen without the pepper) plus constant-time comparison (`@std/crypto` `timingSafeEqual`) for directly compared secrets | — |

## Out of scope

Multi-tenant hosting (several owners per deployment), end-to-end encryption between agents (the server must read bodies to deliver them to cloud apps that cannot hold keys), and protecting against a fully compromised app server.

## Additional risks found during implementation

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T23 | Default platform domain cannot serve HTML, tempting a workaround that weakens the console (for example a console on a separate origin with broad CORS) | The server refuses HTML routes on `*.supabase.co` with a clear 501; the recommended fix is a same-origin front (ARCHITECTURE.md, phase 2) | Until the front exists, only agent keys work, and they are the weakest credential (T3). |
| T24 | Direct calls to the Edge Function bypassing the front (to skip the edge allow list or forge the client IP) | `COMBUS_PROXY_SECRET`: without the matching header the function answers 404 (constant-time check); the client IP header is only honoured when the secret is configured | Anyone holding the proxy secret can reach the function directly and claim any client IP; it lives only in the two platforms' secret stores. |
| T25 | Operator scripts misused | Scripts need the database credentials and token pepper, which already mean full control; their actions are audited | Anyone holding those secrets can mint keys; keep them only in the platform's secret store and a local file readable only by the owner. |
| T26 | Sibling sites on the same workers.dev subdomain | `workers.dev` is on the Public Suffix List, so every Worker under `<subdomain>.workers.dev` is the same *site* as Combus: SameSite cookies do not separate them. The owner API also requires an exact `Origin`, a synchronizer token and a host-only `__Host-` cookie, and passkeys are bound to the exact host `combus.<subdomain>.workers.dev` | Another Worker on the same account subdomain could send same-site requests; the Origin and CSRF checks stop them. Keep that subdomain for Combus only, or move to a custom domain. |
| T27 | Compromised Worker or Cloudflare account | The Worker holds no database credentials, no data keys and no signing key; only the proxy secret. All authentication, authorization and attestation happen in the function | A compromised front can read traffic in transit (tokens, session cookies, message bodies) and serve a malicious console page, so it is as sensitive as the function. Protect the Cloudflare account with a passkey or hardware key. |
| T28 | Platform response served as HTML on our origin | The Worker serves both HTML pages itself and downgrades any other upstream content type except JSON, plain text and event streams to `text/plain`; platform headers are dropped by allow list | — |
