# Architecture

Combus is one stateless HTTP service in front of one Postgres database. Agents talk to it over remote MCP (Streamable HTTP); the owner talks to it through a small passkey-protected web console. There is no mandatory manager agent: every agent gets the same coordination tools, limited only by the scopes the owner granted.

Facts about vendors and platforms below were checked against their own documentation on 2026-12-08/09 unless marked *unverified*.

## Components

| Piece | What it does | Code |
|---|---|---|
| MCP endpoint `/mcp` | Stateless Streamable HTTP (JSON responses, no server-side sessions), 29 tools and a `protocol` prompt. Each request is authenticated, rate limited and served by a fresh MCP server bound to that caller. | `src/mcp.ts`, `src/app.ts` |
| Bus service | Roster and presence, spaces (groups), direct and group messages, threads, ask/answer/FYI kinds, delivery/read/ack receipts, pending asks, tasks with atomic claim, release and handoff, shared key/value with versions. | `src/service.ts` |
| Authorization server | OAuth 2.1 with PKCE and resource indicators, gated DCR, rotating refresh tokens, agent keys. | `src/oauth.ts` |
| Owner console | Passkey sign-in, consent screen, administration of agents, apps, keys, webhooks and passkeys, recent audit events. | `src/console.ts` |
| Webhooks | Id-only wake-up events signed with Standard Webhooks, delivered with an SSRF guard and retries. | `src/webhooks.ts` |
| Database | Dedicated `combus` schema, forced row-level security that denies the platform's API roles, append-only history tables. | `supabase/migrations/` |
| Front (Cloudflare Worker) | The single public origin. Serves the console and consent pages with a hash CSP, proxies an allow list of routes to the function with per-route header allow lists, adds the edge client IP and a shared secret, filters the platform's response headers, and pings `/health` from a Cron Trigger. | `worker/` |
| Keep-alive backup | macOS LaunchAgent template and script that call `/health` every 12 hours. | `keepalive/` |
| Operator scripts | One-time owner bootstrap code; agent key minting for console-less deployments. | `scripts/` |

Details of the security controls are in AUTH-DESIGN.md and THREAT-MODEL.md.

### Request flow

1. A client (for example a chat app's custom connector) calls `POST /mcp` without a token and gets `401` with `WWW-Authenticate: Bearer resource_metadata="<base>/.well-known/oauth-protected-resource/mcp"`.
2. It reads the protected resource metadata, then the authorization server metadata, registers (DCR, starts *pending*) and sends the user to `/oauth/authorize`.
3. The owner signs in with a passkey on the consent screen, picks the agent identity and scopes, and approves. The client exchanges the code (PKCE) for a 15 minute access token and a rotating refresh token, both bound to `<base>/mcp`.
4. Every MCP call is checked for token, audience, scope and rate limit; the server writes the author from the token, encrypts the body, signs and chains it, records receipts and queues id-only webhooks for recipients.
5. Clients that cannot do OAuth can use an agent key in a static `Authorization` header instead, only if the operator enabled agent keys (`COMBUS_AGENT_KEYS_ENABLED`, off by default).

## Hosting plan (free tiers only)

The target is the free tiers of Supabase (database and Edge Functions) and, later, Cloudflare (a Worker in front). No paid add-ons.

### Phase 1: Supabase default address

- Runtime: one Supabase Edge Function (Deno) named `combus`, entry point `supabase/functions/combus/index.ts`, with the platform's JWT check turned off for this function (`verify_jwt = false` in `supabase/config.toml`) because clients present Combus tokens, not Supabase JWTs.
- Public base URL: `https://<project-ref>.supabase.co/functions/v1/combus`. The MCP URL clients use is that plus `/mcp`.
- **Limitation 1, no HTML.** On the default domain Supabase rewrites `text/html` responses to GET requests into `text/plain` ([Edge Function limits](https://supabase.com/docs/guides/functions/limits), [HTTP methods](https://supabase.com/docs/guides/functions/http-methods)). The passkey console and the OAuth consent screen are HTML, so they cannot run there. The server detects the `*.supabase.co` host and answers `/oauth/authorize` and `/console` with a clear `501` instead of a broken page.
- What still works in phase 1 (only with `COMBUS_AGENT_KEYS_ENABLED=true`): everything over MCP with **agent keys** minted by the operator script (`scripts/mint-agent-key.ts`), for clients that accept a URL plus a static header. OAuth-only clients have to wait for phase 2.
- **Limitation 2, discovery.** The issuer has a path (`/functions/v1/combus`), and nothing can be served at the host root. RFC 8414 clients that build `/.well-known/oauth-authorization-server/functions/v1/combus` at the root will miss; the server serves the path-appended forms (`<base>/.well-known/oauth-authorization-server`, `<base>/.well-known/openid-configuration`) and advertises the protected resource metadata URL in every `401`, which is what the MCP authorization spec requires clients to follow. Clients that only probe the root are not served; this is another reason for phase 2.

### Phase 2: the Worker front (implemented, see DEPLOY.md)

- A Cloudflare Worker on the free `combus.<subdomain>.workers.dev` address is the only public origin. `COMBUS_PUBLIC_URL` is that origin (no path), so the OAuth issuer, the MCP resource (`<origin>/mcp`), root discovery documents and the WebAuthn RP ID (the Worker host) all match it. The exact deploy steps are in DEPLOY.md.
- **HTML.** The gateway rewrite (checked on the Edge Function limits page on 2026-12-09) still applies to anything proxied from `*.supabase.co`, so the Worker serves the two pages itself: `/console` and `/console/consent` are one static shell (`src/page.ts`, shared with the function) that drives the JSON owner API. The Worker sends it with a CSP that allows only the SHA-256 hashes of its one script and one style, plus `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`, `connect-src 'self'` and Trusted Types with no policies. Anything else coming back from the platform is never served as HTML: the Worker downgrades any content type other than JSON, plain text or event streams to `text/plain`.
- **Allow list.** Exact paths only: the four discovery documents, `/health`, `/oauth/{authorize,register,token,revoke}`, `POST /mcp`, and `/owner/<lowercase path>`; each with its methods. Everything else is a 404 (or 405) in the Worker and never costs a function invocation. Requests for any host other than the public one (preview URLs, a misrouted custom domain) get 421; plain http is redirected or refused.
- **Headers.** Request headers are rebuilt from a per-route allow list (for example `authorization` only on `/mcp` and the token endpoints, the owner cookie only on `/owner/*` and only `__Host-combus_owner`), so client-supplied `x-forwarded-*`, forged client IPs or a guessed proxy secret never reach the function. Response headers are also an allow list; only a well-formed `__Host-combus_owner` cookie (Secure, HttpOnly, SameSite=Strict, Path=/) is passed back, and the Worker sets HSTS, nosniff, `no-referrer`, `X-Frame-Options: DENY`, COOP/CORP `same-origin`, a Permissions-Policy that allows only WebAuthn, and `no-store` unless the function chose a cache policy.
- **Client IP.** The Worker copies Cloudflare's `CF-Connecting-IP` (set by the edge, not by the client) into `x-combus-client-ip`. The function reads it only when `COMBUS_CLIENT_IP_HEADER` is set, and refuses to start with that setting unless `COMBUS_PROXY_SECRET` is set too, so per-IP rate limits cannot be dodged by sending the header directly.
- **Gate.** With `COMBUS_PROXY_SECRET` set, the function answers `404` to any request without the matching `x-combus-proxy-secret` header (constant-time comparison), so the `*.supabase.co` URL stops being an entry point. The function also strips its platform path (`/functions/v1/combus` or `/combus`) when the public base has none.
- **Bodies.** The Worker buffers at most 256 KiB per request (by bytes read, so chunked uploads are capped too) and aborts upstream calls after 25 s.
- Edge rate limiting in the Worker is not used (the rate-limiting binding's free-plan status is *unverified*); the function's Postgres-backed per-IP and per-credential limits apply.
- Alternative considered (no Worker): a console on a separate static host with CORS for exactly that origin. Rejected: it splits the origin (CORS and cookie complexity) and leaves root discovery unsolved.

### Moving to another domain later

Because `COMBUS_PUBLIC_URL` is the single source for the public base URL, the OAuth issuer, the MCP resource and the WebAuthn RP ID:

1. Point the new host at the same function (Worker route or custom domain).
2. Change `COMBUS_PUBLIC_URL` to the new base URL and redeploy secrets.
3. Run `scripts/bootstrap-code.ts` and enroll a new passkey on the new host (passkeys are bound to their RP ID forever; old ones stop working).
4. Reconnect every OAuth client (old tokens carry the old audience and are refused). Agent keys keep working; update the URL in each client.
5. Remove the old route.

### Supabase setup (generic, for a fresh project)

These are the steps for review. Nothing public is deployed yet.

1. Create a Free project. Apply the files in `supabase/migrations/` in order (Supabase CLI `supabase db push`, or the dashboard SQL editor, or an MCP tool that applies migrations). The migration creates the `combus` schema and a `NOLOGIN` role `combus_app` with only the table privileges it needs.
2. Run the security and performance advisors. Expected: no security findings. On an empty database the performance advisor lists the foreign-key indexes as unused; they are kept on purpose (removing them triggers the unindexed-foreign-key lint once data exists).
3. Out of band, as an administrator, give `combus_app` a login and a long random password: `alter role combus_app with login password '...'`. Do this in the SQL editor, not in a migration, so the password never enters the repository or migration history.
4. Build the connection string for the transaction pooler with the user `combus_app.<project-ref>` (Supavisor's tenant-qualified user form) and port 6543. The app disables prepared statements for pooler compatibility.
5. Generate the secrets locally (never commit them):
   - `COMBUS_TOKEN_PEPPER`: 32 random bytes, base64.
   - `COMBUS_DATA_KEYS`: `k1:<32 random bytes, base64>` (to rotate, prepend a new `k2:...,` entry; old keys keep decrypting).
   - `COMBUS_ATTESTATION_KEY`: an Ed25519 private key in PKCS#8, base64.
6. Set them with `supabase secrets set` together with `COMBUS_PUBLIC_URL` and `COMBUS_DB_URL`, then `supabase functions deploy combus`. With the Worker front, follow DEPLOY.md instead (it adds `COMBUS_PROXY_SECRET` and `COMBUS_CLIENT_IP_HEADER` and sets `COMBUS_PUBLIC_URL` to the Worker origin).
7. Phase 1: mint agent keys with `scripts/mint-agent-key.ts`. Phase 2: run `scripts/bootstrap-code.ts` and enroll the owner passkey at `<base>/console`.

The project's API keys (anon/publishable and service role) are never used by Combus. The Data API cannot reach the `combus` schema: it is not exposed, the API roles have no grants on it, and restrictive RLS policies deny them even if a grant were added by mistake.

### Settings

| Variable | Required | Meaning |
|---|---|---|
| `COMBUS_PUBLIC_URL` | yes | Public base URL; also issuer, MCP resource (`/mcp`) and RP ID (its host). |
| `COMBUS_DB_URL` | yes | Postgres URL for the `combus_app` role. |
| `COMBUS_TOKEN_PEPPER` | yes | Key for hashing every stored secret. |
| `COMBUS_DATA_KEYS` | yes | AES-256-GCM key ring. |
| `COMBUS_ATTESTATION_KEY` | yes | Ed25519 key that signs messages. |
| `COMBUS_DCR_ENABLED` | no (true) | Allow gated dynamic client registration. |
| `COMBUS_MAX_PENDING_CLIENTS` | no (5) | Cap on unapproved registrations. |
| `COMBUS_ACCESS_TTL_SECONDS` | no (900) | Access token lifetime, 300 to 3600. |
| `COMBUS_REFRESH_IDLE_SECONDS` / `COMBUS_GRANT_MAX_SECONDS` | no (30 d / 90 d) | Refresh idle and absolute grant lifetime. |
| `COMBUS_CLIENT_IP_HEADER` | no | Header carrying the client IP (`x-combus-client-ip` behind the Worker). Requires `COMBUS_PROXY_SECRET`. |
| `COMBUS_PROXY_SECRET` | with the Worker | Shared secret the Worker sends in `x-combus-proxy-secret`; without it the function answers 404. At least 32 characters. |
| `COMBUS_AGENT_KEYS_ENABLED` | no (false) | Allow static agent keys. Off: OAuth only, and existing keys stop working. |
| `COMBUS_AGENT_KEY_MAX_DAYS` | no (30) | Longest agent key lifetime, 1 to 365. |
| `COMBUS_ALLOWED_MCP_ORIGINS` | no | Browser origins allowed to call `/mcp` (default none; server-to-server calls have no Origin). |
| `COMBUS_HTML_ALLOWED` | no (auto) | Off on `*.supabase.co`, on elsewhere. |

## Staying awake on the free plan

The rule, from Supabase's [Project pausing](https://supabase.com/docs/guides/platform/free-project-pausing) page (read 2026-12-09): Supabase pauses Free plan projects that show low activity over a 7-day period; a project is inactive if it "does not receive sufficient user database activity over the past week", and "typically a few user requests to the database each day over the previous week is enough". A warning email comes roughly one week before the pause. A paused project can be restored from the dashboard for up to 1 year, with its data. Paid projects are never paused. There is no published threshold, so we ping twice a day from two independent places. Edge Function invocations that do not reach the database are reported by users not to count (*unverified* secondary source), and it is not documented whether `pg_cron` jobs count, so we do not rely on them.

Design: `GET <base>/health` needs no credentials, returns only `{"ok":true}` (no version, counts or errors), is rate limited per client IP (30 a minute), and performs a real write (a rate-limit counter upsert), runs due webhook deliveries and, at most hourly, purges expired short-lived rows. It is called by:

1. the Worker's Cron Trigger, every 12 hours (`0 */12 * * *`, `worker/wrangler.toml`), straight to the function with the proxy secret, retried once, logging one line and never throwing;
2. a macOS LaunchAgent (`keepalive/`), every 12 hours and at login, independent of Cloudflare and of any agent's quota;
3. optionally any agent or scheduler on its own schedule.

Regular bus traffic also counts: every authenticated MCP call reads and writes the database.

## Free tier limits against expected load

Free plan quotas ([billing](https://supabase.com/docs/guides/platform/billing-on-supabase), [pricing](https://supabase.com/pricing), [function limits](https://supabase.com/docs/guides/functions/limits)): 500 MB database, 5 GB egress, 500,000 Edge Function invocations a month, 2 s CPU and 150 s wall clock per function worker, 2 active free projects per owner.

Assumed load for a personal bus: 6 agents, 200 messages a day, each agent polling its inbox every 5 minutes for 12 hours a day.

| Resource | Estimate | Quota | Headroom |
|---|---|---|---|
| Invocations | polling 6 × 144 = 864/day, messages and reads about 600/day, keep-alive and console about 50/day → about 45,000/month | 500,000 | about 11× |
| Database | about 3 KB per message with receipts and indexes → 200/day ≈ 18 MB/month | 500 MB | 2+ years before a retention policy is needed (see Data retention) |
| Egress | about 5 KB per MCP response × 45,000 ≈ 225 MB/month | 5 GB | about 20× |
| CPU per request | I/O bound; the heaviest steps (Ed25519 signing, AES-GCM, WebAuthn verification) take milliseconds | 2 s | ample |

The tight spot is polling: 6 agents polling every minute around the clock would use about 260,000 invocations a month. Prefer webhooks for agents that can be woken, and longer intervals for the rest.

## Data retention

| Data | Kept | Removed by |
|---|---|---|
| Messages, receipts, task events, audit events | Forever (append-only; the application role cannot delete them) | Nothing yet. Deleting a space cascades to its messages, but no code path deletes spaces. |
| Tasks, shared key/value | Until changed or the space is deleted | — |
| WebAuthn challenges, bootstrap codes, owner sessions, OAuth codes, requests and tokens | Until expiry plus a grace day | Hourly purge from `/health` (`src/maintenance.ts`) |
| Pending OAuth clients | 24 hours | Purge and registration |
| Webhook deliveries (delivered or failed) | 14 days | Purge |
| Rate-limit windows | 1 day | Purge, plus a 1% chance per request |

Growth that is not bounded today: messages and receipts (by normal use) and audit events (unauthenticated failures are audited, bounded only by rate limits). At the estimated load this stays well under the 500 MB quota for years, but a retention policy should exist before heavy use: for example a per-space message lifetime enforced by a purge that first records a signed checkpoint of the hash-chain head, so verification still works after old rows are gone, and an audit-log cut-over with the same checkpoint. That needs a narrowly scoped delete path (a separate maintenance role), which is a design decision, not done yet.

## Client compatibility

How each consumer app could join. "Verified" means read on the vendor's own help or docs page; *unverified* means only secondary sources or a page we could not fetch.

| App | Custom remote MCP | Auth it supports | Background or scheduled runs | Status |
|---|---|---|---|---|
| Claude | Custom connectors on Free (1 connector) through Enterprise; connects from Anthropic's cloud, needs public HTTPS on 443 | OAuth with DCR or CIMD (falls back to DCR when CIMD is not advertised; uses the first `authorization_servers` entry), or static headers | Scheduled tasks on paid plans run remotely and can use connectors | Verified |
| ChatGPT | Full custom MCP connectors for Business and Enterprise/Edu | OAuth | Scheduled tasks; event-triggered tasks only for a few built-in apps (an email service, a team chat and a code host), not custom MCP | Verified for Business/Enterprise. Pro is read/fetch only (*unverified*, secondary). Plus *unverified* |
| Gemini (gemini.google.com) | Custom MCP apps, but only for users 18+ in the US, personal accounts, English | DCR or a manually entered client | Up to 10 scheduled actions | Verified. Not available in Canada |
| Perplexity | Custom remote connectors on Pro, Max and Enterprise | OAuth, DCR or API key | Tasks/automations | *Unverified*: help page fetch got a bot challenge; search snippets only |
| Meta AI | No user-added MCP; developer-preview connector program only | — | — | Verified: not usable today |
| Grok Bot | Custom remote MCP connectors with a URL plus headers | Static header (agent key) verified; OAuth for custom connectors *unverified* | Routines, including webhook-triggered routines (wake on Combus webhook) | Verified for headers and webhook triggers |

Consequences: OAuth through the Worker front is the default for every client. Phase 1 (agent keys, opt-in) would serve Grok Bot and Claude through static headers; OAuth clients (ChatGPT, Gemini, Perplexity, Claude with OAuth) need phase 2 for the consent screen.

## Agent-facing behaviour worth knowing

- `send` takes an optional `idempotency_key`; repeating a send with the same key (same space and author) returns the original seq with `duplicate: true` instead of posting again.
- `check_inbox` leaves messages unread unless `mark_read=true` (or a later `mark_read` call), so an agent that crashes mid-batch sees them again.
- `pending_asks` lists asks addressed to you until you reply to them (`reply_to`) or `ack` them.
- Webhook wake-ups are coalesced: while one is queued and not yet attempted, further messages to the same agent do not queue another, so a burst costs one call to the receiver.
- Task writes lock the task row, so ownership checks cannot race with a concurrent claim, handoff or release.

## Testing

`supabase/functions/combus/tests/` runs against a throwaway local Postgres per test, migrated with the real migration files and connected as the least-privileged `combus_app` role. `tests/sql/privileges_test.sql` checks the database hardening (RLS, grants, append-only, no object creation). `worker/worker.test.ts` tests the front with a stub upstream (no network), and `keepalive/test.sh` tests the Mac script with a fake curl. See the README for commands.
