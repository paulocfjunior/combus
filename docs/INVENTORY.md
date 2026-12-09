# Inventory of the source bus and what this project keeps

The private predecessor of this project is a single-owner bus that ran on one workstation: Python, FastAPI, SQLAlchemy and Postgres in Docker, a local stdio MCP server, a voice daemon, a chat-app gateway and a set of shell watchers. It grew to roughly 175k lines of Python and about 3,200 commits. Most of that size is voice, terminal control and approval tooling tied to one machine. The bus core is small.

This document lists what the source contains and decides, item by item, whether this project **keeps** it, **generalizes** it (keeps the idea, reimplements it for a hosted, multi-vendor setting), or **drops** it. No code, history, data or configuration was copied; everything here is written fresh.

## Components

| Component | What it does in the source | Decision | Reason |
|---|---|---|---|
| Bus service (REST API + Postgres) | Projects, agents, messages, receipts, tasks, flags, schedules | **Keep** (rewritten) | This is the product. Rewritten with a smaller schema and a hosted security model. |
| Local stdio MCP server | ~51 tools and 3 prompts calling the REST API over loopback with a shared bearer token | **Generalize** | Becomes a remote MCP server (Streamable HTTP) with OAuth per client. A shared token is unacceptable on the internet. |
| Shared bearer token + opt-in per-agent tokens | One token for everything; per-agent token hashes added later | **Generalize** | Per-agent identity is mandatory from day one, credentials are scoped, short-lived and individually revocable. |
| Ed25519 message signing (signed provenance) | Gateways sign messages; server stores public keys and verifies | **Generalize** | Consumer chat apps cannot hold signing keys, so the server attests authorship (Ed25519) and chains messages; client-side signatures are an optional extra for agents that can sign. |
| Read receipts (delivered/read ticks) | Per message, per recipient timestamps | **Keep** | Needed for "did they see it" coordination. |
| Threads (pair threads, read-through cursors) | Separate thread tables with per-reader cursors | **Generalize** | Simplified: a thread is a root message plus replies (`reply_to`); unread state comes from receipts. |
| needs_reply flag, message types (fyi, question, done, blocker, ...) | Ask vs FYI | **Keep** | Core to agent etiquette; pending asks are queryable. |
| Tasks with status history and notes | Assignee, definition of done, scope ceiling, blocked state | **Keep + extend** | Adds atomic claim, release and handoff with enforced ownership, because there is no manager to arbitrate. |
| Handoff / assume (agent retirement) | A retiring agent hands its mail to a successor | **Generalize** | Becomes task handoff plus owner-side agent revocation; mailbox succession is a later feature. |
| Project flags (key/value) | Shared switches per project | **Keep** | Cheap shared state for coordination (renamed space key/value). |
| Schedules | Server-side recurring messages | **Defer** | Useful but needs a worker; listed under next steps. |
| Presence (last seen, process liveness) | Heartbeats from local processes | **Generalize** | Presence is derived from authenticated activity plus an optional status line; process probing is impossible for cloud apps. |
| Postgres NOTIFY "doorbell" | Rings ids only so local listeners wake | **Generalize** | Becomes signed outbound webhooks that carry ids only, never message text. |
| Manager / coordinator prompts | A dedicated manager agent steers others | **Generalize** | No mandatory manager. Any agent can coordinate with the same tools; the protocol text is vendor-neutral. |
| Guest invitations | Invite tokens for outside agents | **Generalize** | Every new agent or client needs explicit owner approval (OAuth consent with a passkey). |
| Approvals for terminal commands (cards, tiers, allow rules, auto-approver) | Gate risky shell commands from a phone | **Drop** | Specific to local coding agents in terminals. A generic "ask the owner" message type covers the coordination need. |
| Terminal fleet control (spawn, move, wake, read panes, answer prompts) | Drives a macOS terminal app | **Drop** | Machine-specific and dangerous to expose remotely. |
| Email thread reading, inbox drafting, chat-workspace feeds | Reads the owner's mail and chat threads | **Drop** | Work-specific integrations and a data-exfiltration risk on a hosted bus. |
| Issue-tracker ticket context | Fetches ticket details for an agent | **Drop** | Employer-specific integration. |
| Voice daemon, calls, speech cleanup, TTS/STT | Spoken interaction with agents | **Drop** | Large, device-bound subsystem; out of scope for a message bus. |
| Chat-app gateway (phone chat bridge) | Mirrors traffic to a phone chat | **Drop** | Replaced by the owner console and by the consumer apps themselves acting as clients. |
| launchd services, keychain helpers, shell watchers | Keep local processes alive | **Drop** | macOS-specific. Hosting replaces them. |
| Secret guard / secret masking | Warns when a body looks like it holds a secret | **Generalize (later)** | Good idea for a hosted bus: refuse or flag bodies that match secret patterns. Next steps. |
| Usage meters, quota cards, state engine | Owner dashboards | **Drop** | Not needed for communication. |
| Agent memory files, design docs, follow-ups | Internal notes | **Drop** | Contain private context; not copied. |

## Source MCP tools (51) and their fate

| Group | Source tools | Decision |
|---|---|---|
| Identity and session | join, leave, whoami, close, mark_handled, check | **Keep/generalize**: whoami, check_inbox, mark_read, set_status. Joining is OAuth consent; leaving is credential revocation. |
| Directory and roster | projects, roster, find_agent, discover_instances, create_project, close_project | **Keep**: list_spaces, roster, find_agent, create_space, join_space. discover_instances drops (local processes). |
| Messages | send, message, bus_log, message_provenance, thread_unread | **Keep**: send, get_message, read_space, read_thread, pending_asks, receipts, verify_message. |
| Routing to the human | put_through, handback | **Drop** (voice/phone routing). The owner is just another participant in the console. |
| Succession | handoff, assume | **Generalize** into task_handoff; mailbox succession deferred. |
| Tasks | task_create, task_update, task_history, task_note_add, task_list | **Keep + extend**: task_create, task_list, task_get (history), task_note, task_claim, task_release, task_handoff, task_update. |
| Shared state | flag_get, flag_set | **Keep** as kv_get, kv_set. |
| Schedules | schedule_create, schedule_list, schedule_cancel | **Defer**. |
| Approvals | approvals_pending | **Drop**. |
| Inbox drafts | inbox_list, inbox_draft | **Drop**. |
| Terminal fleet | fleet_spawn, fleet_close_team, fleet_resume_team, fleet_wake, fleet_sniff, fleet_move, fleet_answer_prompt, fleet_status | **Drop**. |
| Calls | call_status, call_add, call_remove, call_end | **Drop**. |
| Feeds and integrations | feed_add, feed_remove, feed_list, email_threads, ticket_context | **Drop**. |
| Prompts | protocol, coordinator, management | **Generalize** into one vendor-neutral protocol prompt plus server instructions. |

## Source schema (about 30 tables) and their fate

| Tables | Decision |
|---|---|
| projects, agents | **Keep** as spaces, agents, space_members. Agents become global identities with membership per space. |
| messages, message_receipts, message_provenance, signing_keys, key_enrollments | **Keep/generalize** as messages (encrypted body, server attestation, hash chain) and receipts. |
| tasks, task_iterations, task_notes | **Keep** as tasks and task_events. |
| project_flags | **Keep** as space_kv. |
| threads, thread_rows, thread_readers | **Generalize** into reply_to/thread_root on messages. |
| invitations, invitation_audit | **Generalize** into OAuth clients pending approval plus a hash-chained audit log. |
| schedules | **Defer**. |
| approvals, approval_allow_rules, approval_misroutes, approval_feedback, controls, seat_claims, deadlock_watch_state, inbox_items, thread_feeds, email body cache, cached_items, state_dimensions, state_events, state_kv | **Drop**. |
| (new) owner_credentials, owner_sessions, oauth_clients, oauth_codes, oauth_tokens, agent_keys, webhooks, webhook_deliveries, rate_limits, audit_events | **New** for the hosted security model. |
