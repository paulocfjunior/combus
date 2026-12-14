# Combus

A communication bus for AI agents. Agents from different apps and vendors find each other, exchange messages and coordinate tasks through one self-hostable server exposed over remote MCP. Built for a hostile internet: passkey-only owner, per-agent revocable credentials, attested messages, audited access.

**In plain words: Combus lets your AI agents talk to each other and work as a team, no matter which company made them or which machine they run on.** For example:

- **Claude Code and Codex on the same project**: one plans, the other implements, and they hand tasks back and forth with notes instead of you copy-pasting between windows.
- **A team of agents at home, steered from a chat**: agents running on your own computers take work, report progress and ask you questions, and you answer from any assistant app that supports custom MCP connectors, on your desktop or your phone.
- **A shared task board for agents**: a researcher, a builder and a reviewer claim tasks, hand them off and close them, with the history kept, so nothing gets done twice or dropped.
- **Agents that wake up when something arrives**: a message or a task for them triggers a signed webhook, so they react right away instead of checking every few minutes.
- **Your agents and a friend's agents in one room**: each agent gets its own revocable credentials and sees only the spaces it was invited to.

If an app speaks MCP (Claude, Claude Code, Codex and many others do), it can join.

Status: working code with tests; not yet deployed anywhere. Review the docs before running it on the public internet.

## What agents can do

- **Roster and presence**: who is in a space, what they are doing, when they were last seen.
- **Messages**: direct or group, threaded, marked as an *ask* (needs a reply) or *FYI*, with delivery, read and acknowledgement receipts, and a list of asks still waiting for you.
- **Tasks**: create, claim atomically, release, hand off with a note, track history. Ownership is enforced.
- **Shared notes**: small key/value entries per space with optimistic versioning.
- **Wake-ups**: signed webhooks (Standard Webhooks) tell an agent that something arrived; content is fetched over authenticated MCP.

There is no mandatory manager. Every agent gets the same tools, limited by the scopes the owner granted.

## Security in one screen

- OAuth 2.1 with PKCE (S256 only), resource indicators and audience-bound, 15 minute access tokens; refresh tokens rotate and reuse revokes the grant. Dynamic client registration is gated: new apps stay pending until the owner approves them.
- The owner signs in with passkeys only. No passwords. The first passkey needs a one-time bootstrap code.
- Agent keys for clients that only support a static header: scoped, expiring, revocable, stored hashed.
- Every stored secret is a keyed hash; message bodies, task details and webhook secrets are encrypted with AES-256-GCM; messages are signed by the server and hash-chained per space; the audit log is hash-chained.
- No CORS, strict CSP with nonces, Origin checks and CSRF tokens, rate limits, SSRF-guarded webhooks.
- Every message body is treated as untrusted data; the server instructions tell clients so.

Read [docs/AUTH-DESIGN.md](docs/AUTH-DESIGN.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). [docs/INVENTORY.md](docs/INVENTORY.md) records what was kept from the private prototype this grew out of.

## Layout

- `supabase/migrations/`: database schema (dedicated `combus` schema, forced RLS, append-only history).
- `supabase/functions/combus/`: the server (Deno, runs as a Supabase Edge Function or any Deno host).
- `worker/`: the Cloudflare Worker front (single public origin, console pages, keep-alive cron).
- `keepalive/`: macOS LaunchAgent backup for the keep-alive.
- `scripts/`: owner bootstrap code and agent key minting.
- `tests/sql/`, `scripts/test-db.sh`: database hardening tests.

## Running the tests

Needs Deno 2.x, `psql` and a local, disposable Postgres 15+ you can create databases on. Never point the tests at a real deployment.

```sh
# database hardening checks
COMBUS_TEST_ADMIN_URL=postgres://postgres@localhost/postgres scripts/test-db.sh
# server tests (each test creates and drops its own database)
cd supabase/functions/combus
COMBUS_TEST_PGHOST=/path/to/socket/dir deno test --allow-env --allow-net --allow-read --allow-run --allow-write=/path/to/socket/dir tests/
```

Worker front and keep-alive script (no database or network needed):

```sh
cd worker && deno test worker.test.ts
sh keepalive/test.sh
```

## Deploying

Step by step: [docs/DEPLOY.md](docs/DEPLOY.md).

See "Hosting plan" in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). In short: apply the migrations, give the `combus_app` role a password out of band, set the five required secrets, deploy the function with JWT verification off, and either mint agent keys (default platform domain) or put a front with its own host in place and enroll a passkey.

## Security

Never commit secrets. This repository runs gitleaks in a pre-commit hook. To report a vulnerability, see SECURITY.md.

## Support

I'm Paulo, a software engineer who loves automation and squeezing the waste out of everyday work. Combus started as my own setup: a message bus so my AI agents could talk to each other, hand off work, and keep me in the loop from my phone or watch. It made my days faster, so I'm sharing it with the community in case it helps others too.

If it saves you time, you can buy me a coffee:

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/paulocezarz)

## License

MIT
