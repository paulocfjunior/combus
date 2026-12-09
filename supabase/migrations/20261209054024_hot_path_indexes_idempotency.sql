-- Review fixes for the hot queries and retried sends.
--
-- 1. pending_asks scanned every needs_reply message and anti-joined replies. A receipt
--    now carries awaiting_reply (true while an ask to that recipient is unanswered),
--    with a small partial index, so the query only touches open asks.
-- 2. Retried tool calls must not post a message twice: an optional idempotency key,
--    unique per space and author.
-- 3. task_list orders by recent activity.
-- 4. The inbox query reads receipts by (agent_id, message_id) for unread rows.

alter table combus.receipts add column if not exists awaiting_reply boolean not null default false;

update combus.receipts r set awaiting_reply = true
  from combus.messages m
 where m.id = r.message_id and m.needs_reply and r.acked_at is null and not r.awaiting_reply;

create index if not exists receipts_open_asks_idx on combus.receipts (agent_id) where awaiting_reply;

drop index if exists combus.receipts_agent_idx;
create index if not exists receipts_unread_idx on combus.receipts (agent_id, message_id) where read_at is null;

alter table combus.messages add column if not exists idempotency_key text
  check (idempotency_key is null or idempotency_key ~ '^[A-Za-z0-9_.:-]{8,64}$');
create unique index if not exists messages_idempotency_idx
  on combus.messages (space_id, author_name, idempotency_key) where idempotency_key is not null;

create index if not exists tasks_space_updated_idx on combus.tasks (space_id, updated_at desc);
