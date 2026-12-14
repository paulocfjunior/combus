# Deploying Combus (free tiers)

This is the exact sequence for a Supabase Free project behind a Cloudflare Worker on the Workers Free plan. Nothing in this repository deploys by itself. Steps marked **(owner)** need Paulo (an account login, a password he chooses, or a passkey on his own device); the rest can be run by anyone holding the local env file.

Checked against vendor docs on 2026-12-09: [Workers limits](https://developers.cloudflare.com/workers/platform/limits/), [Cron Triggers](https://developers.cloudflare.com/workers/configuration/cron-triggers/), [Observability pricing](https://developers.cloudflare.com/observability/pricing/), [Supabase project pausing](https://supabase.com/docs/guides/platform/free-project-pausing), [Edge Function limits](https://supabase.com/docs/guides/functions/limits).

## Everyday use (npm scripts)

Setup once per machine (Node 20+; no brew needed, the Supabase CLI, Wrangler and Deno come from `npm ci`):

```sh
npm ci
npm run login        # supabase + wrangler login, then supabase link
```

Commands read secrets from `~/.config/combus-oss/prod.env` (must be mode 600). Override with `ENV_FILE=...`; `PROJECT_REF`, `PUBLIC_URL` and `ORIGIN_URL` can be overridden the same way.

| Command | What it does |
|---|---|
| `npm test` | Worker tests; function tests too when `COMBUS_TEST_PGHOST` points at a local throwaway Postgres |
| `npm run health` | Smoke checks from step 7 against the public URL (no credentials) |
| `npm run deploy` | Tests, then deploy the function, then the Worker |
| `npm run deploy:function` / `npm run deploy:worker` | Deploy one side only; the Worker deploy always sets both URL vars |
| `npm run migrate` | `supabase db push` |
| `npm run secrets:push` | Push only the function secrets (names printed, never values); `SECRETS_PUSH_DRY_RUN=1` to preview |
| `npm run worker:secret` | Set the Worker `PROXY_SECRET` from `COMBUS_PROXY_SECRET` |
| `npm run bootstrap-code` | Mint a one-time owner passkey enrollment code |
| `npm run logs` / `npm run rollback:worker` | Tail Worker logs / roll the Worker back |

## The result

```
client / browser ──https──▶ combus.<subdomain>.workers.dev   (Worker: pages, allow list, headers, cron)
                                 │  x-combus-proxy-secret, x-combus-client-ip
                                 ▼
                    <project-ref>.supabase.co/functions/v1/combus   (Edge Function: refuses anything without the secret)
                                 ▼
                    Postgres, schema combus, role combus_app
```

The Worker origin `https://combus.<subdomain>.workers.dev` is the only public origin: it is `COMBUS_PUBLIC_URL`, the OAuth issuer, the MCP resource (`<origin>/mcp`) and the WebAuthn RP ID (`combus.<subdomain>.workers.dev`). Passkeys enrolled there are bound to that host forever.

## Free-plan limits that matter

| Item | Free limit | Our use |
|---|---|---|
| Worker requests | 100,000 a day ([limits](https://developers.cloudflare.com/workers/platform/limits/)) | about 1,500 a day at the expected load (ARCHITECTURE.md) |
| Worker CPU | 10 ms per request and per Cron Trigger run | header filtering and one SHA-256 per page; no crypto-heavy work in the Worker |
| Cron Triggers | 5 per account on Free (1,000 on Paid), same page | 1 (`0 */12 * * *`) |
| Workers Logs | Free plan: 0.5 GB ingestion a day, 7 days retention; ingestion stops (no charge) when reached ([Observability pricing](https://developers.cloudflare.com/observability/pricing/), from 2026-12-01) | a few lines a day |
| Supabase pause | Free projects with too little user database activity over 7 days are paused; "a few user requests to the database each day" is typically enough ([project pausing](https://supabase.com/docs/guides/platform/free-project-pausing)) | Worker cron every 12 h, Mac LaunchAgent every 12 h (`keepalive/`), and all regular MCP traffic, which reads and writes the database on every call |

No paid feature is used: no custom domain, no Workers KV, no rate-limiting binding, no Paid CPU limits.

## Secrets and settings (names only)

Generate values locally and keep them in a file outside the repository with mode 600 (for example `~/.config/combus/prod.env`). Never paste them into chat, issues or commits.

| Name | Where | How to make it |
|---|---|---|
| `COMBUS_PUBLIC_URL` | function secret | the Worker origin, `https://combus.<subdomain>.workers.dev` |
| `COMBUS_DB_URL` | function secret | transaction pooler URL, user `combus_app.<project-ref>`, port 6543, the password from step 3 |
| `COMBUS_TOKEN_PEPPER` | function secret | `openssl rand -base64 32` |
| `COMBUS_DATA_KEYS` | function secret | `k1:` followed by `openssl rand -base64 32` |
| `COMBUS_ATTESTATION_KEY` | function secret | `openssl genpkey -algorithm ed25519 -outform DER \| base64` (PKCS#8) |
| `COMBUS_PROXY_SECRET` | function secret **and** Worker secret `PROXY_SECRET` (same value) | `openssl rand -base64 48 \| tr -d '\n'` (at least 32 characters) |
| `COMBUS_CLIENT_IP_HEADER` | function secret | the literal `x-combus-client-ip` (not secret; only honoured when `COMBUS_PROXY_SECRET` is set) |
| `PUBLIC_URL` | Worker var | same as `COMBUS_PUBLIC_URL` |
| `ORIGIN_URL` | Worker var | `https://<project-ref>.supabase.co/functions/v1/combus` |

Optional function settings are listed in ARCHITECTURE.md ("Settings"). Leave `COMBUS_AGENT_KEYS_ENABLED` unset: static agent keys are off by default and OAuth is the only way in. Turn them on (30 day cap by default) only for a client that cannot do OAuth.

## Steps

Tools: Supabase CLI, Node 20+ (for `npx wrangler@4`), Deno 2.x, `openssl`. Set `WRANGLER_SEND_METRICS=false` to turn off Wrangler telemetry.

1. **(owner) Log in to both CLIs** on the machine that deploys:
   `supabase login` and `npx wrangler@4 login`. If the Cloudflare account has no workers.dev subdomain yet, pick one in the dashboard (Workers & Pages); it becomes part of the RP ID, so choose it once.
2. **Link and migrate the database.**
   `supabase link --project-ref <project-ref>`, then `supabase db push` (applies `supabase/migrations/` in order). Run the security advisor afterwards; it should report nothing for the `combus` schema.
3. **(owner) Give `combus_app` a login**, in the dashboard SQL editor (never in a migration or a file in the repo):
   `alter role combus_app with login password '<long random password>';`
   Put the resulting pooler URL in the env file as `COMBUS_DB_URL`.
4. **Generate the other secrets** into the env file (table above).
5. **Deploy the Worker first**, from `worker/`:
   ```sh
   cd worker
   npx wrangler@4 secret put PROXY_SECRET            # paste COMBUS_PROXY_SECRET
   npx wrangler@4 deploy \
     --var PUBLIC_URL:https://combus.<subdomain>.workers.dev \
     --var ORIGIN_URL:https://<project-ref>.supabase.co/functions/v1/combus
   ```
   Until the function is deployed the Worker answers `502 upstream_unavailable`; that is expected.
6. **Set the function secrets and deploy the function**, from the repo root:
   ```sh
   supabase secrets set --env-file ~/.config/combus/prod.env
   supabase functions deploy combus                 # verify_jwt = false comes from supabase/config.toml
   ```
7. **Smoke test** (no credentials needed):
   ```sh
   W=https://combus.<subdomain>.workers.dev
   curl -s $W/health                                # {"ok":true}
   curl -s -o /dev/null -w '%{http_code}\n' https://<project-ref>.supabase.co/functions/v1/combus/health   # 404: direct calls are refused
   curl -s $W/.well-known/oauth-authorization-server | grep -o '"issuer":"[^"]*"'   # the Worker origin
   curl -sI $W/console | grep -iE 'content-type|content-security-policy'          # text/html and a sha256 CSP
   curl -s -X POST $W/mcp -o /dev/null -w '%{http_code}\n'                         # 401 with a WWW-Authenticate header
   ```
   Also check once that the owner cookie survives the platform hop: after step 8, `/owner/state` in the console must load (if it says "sign in" right after signing in, the gateway dropped the cookie; see "Open checks").
8. **(owner) Enroll the first passkey.** On a trusted machine with the env file loaded:
   `deno run --allow-env --allow-net --config supabase/functions/combus/deno.json scripts/bootstrap-code.ts`
   then open `<origin>/console` on the device that holds the passkey and paste the code within 15 minutes. Add a second passkey (another device) from the console right away, as recovery.
9. **Keep-alive.** The Worker cron is active after step 5 (check **Workers & Pages → combus → Settings → Trigger events**, and its log lines `combus keep-alive: ok 200` in Workers Logs). **(owner)** Install the Mac backup from `keepalive/README.md` if wanted. Any agent can also call `GET <origin>/health` on its own schedule; it needs no credentials and returns only `{"ok":true}`.
10. **(owner) Connect clients** over OAuth: see the next section. MCP URL: `<origin>/mcp`.

## Connect your first agent (OAuth)

The same flow works for any client that supports remote MCP with OAuth and dynamic client registration. You need the passkey from step 8 on the device where the browser opens.

1. **Add the connector in the app.**
   - **Claude** (web or desktop): Settings → Connectors → *Add custom connector*. Name it (for example "Combus"), paste `https://combus.<subdomain>.workers.dev/mcp`, leave the OAuth client ID and secret fields empty (Claude registers itself), and save. Custom connectors are available on Free (one connector) and paid plans; Claude connects from Anthropic's cloud, so the Worker URL must be public, which it is.
   - **Perplexity** (Pro, Max or Enterprise): Settings → Connectors → add a custom remote connector with the same URL and OAuth authentication. *Unverified:* the menu names come from search snippets, because Perplexity's help page could not be fetched; follow the labels you see.
2. **The app registers itself.** It reads `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`, then calls `/oauth/register`. That client is created **pending**: it cannot get a token until you approve it, and it expires after 24 hours if you don't.
3. **Click Connect in the app.** A browser tab opens on `<origin>/oauth/authorize` and is sent to `<origin>/console/consent`.
4. **Check the address bar** shows exactly `combus.<subdomain>.workers.dev`, then sign in with your passkey.
5. **Read the request.** The page shows the app name (marked "new, unapproved app" the first time) and "Returns to: <host>". The host must be the app's own (for example `claude.ai`); if it is anything else, press **Deny**.
6. **Pick the agent identity** (type a new name such as `claude-web` to create it, or pick an existing one) and untick scopes it does not need (`spaces:manage` is rarely needed). Press **Approve**; if the last passkey check is older than 5 minutes, the browser asks for the passkey again (step-up).
7. **Back in the app**, the connector shows as connected. Ask it to call the `whoami` tool: it should answer with the agent name and scopes you chose. Then `protocol` gives it the usage rules.
8. **Later:** access tokens last 15 minutes and refresh on their own; the grant lasts up to 90 days (30 days idle). Revoke an app or agent from `<origin>/console` at any time; it takes effect on the next call.

If the consent page says "sign in" again right after signing in, the owner cookie did not survive the platform hop: see "Open checks" below.

## Changing things later

- **Rotate the proxy secret:** `wrangler secret put PROXY_SECRET` and `supabase secrets set COMBUS_PROXY_SECRET=...` with the same new value, back to back; requests fail with 404 for the seconds in between.
- **Custom domain later:** see "Moving to another domain later" in ARCHITECTURE.md (new passkey, reconnect OAuth clients).
- **Roll back the front:** `npx wrangler@4 rollback`. Removing `COMBUS_PROXY_SECRET` and `COMBUS_CLIENT_IP_HEADER` from the function re-opens the direct function URL (HTML pages then refuse to render there).

## Open checks before trusting it with real data

- The Supabase gateway is expected to pass the `cookie`, `x-combus-proxy-secret` and `x-combus-client-ip` request headers and the `set-cookie` response header unchanged. That is *unverified* until step 7 runs against the real project.
- The gateway's own request size limit is not documented in our sources; the Worker caps bodies at 256 KiB and the function caps MCP bodies at 64 KiB.
