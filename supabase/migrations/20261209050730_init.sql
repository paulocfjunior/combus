-- Combus initial schema.
-- Everything lives in the dedicated "combus" schema, which is NOT exposed through the
-- Supabase Data API. Defence in depth on top of that:
--   * RLS on every table, a RESTRICTIVE deny-all policy for anon/authenticated,
--     and a permissive policy only for the dedicated application role combus_app.
--   * No grants at all for anon, authenticated or public.
--   * No functions, so no SECURITY DEFINER and no search_path exposure.
--   * Secrets are stored only as keyed hashes; bodies only as AES-GCM ciphertext.
-- The application role is created NOLOGIN here. Its password is set out of band
-- by the operator (never in this repository).

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'combus_app') then
    create role combus_app nologin noinherit nocreatedb nocreaterole;
  end if;
end
$$;

create schema if not exists combus;
revoke all on schema combus from public;

-- ---------------------------------------------------------------- identities
create table combus.agents (
  id            uuid primary key default gen_random_uuid(),
  name          text not null unique check (name ~ '^[a-z0-9][a-z0-9_-]{1,31}$'),
  display_name  text not null default '' check (length(display_name) <= 80),
  description   text not null default '' check (length(description) <= 500),
  status        text not null default 'active' check (status in ('active', 'revoked')),
  status_line   text not null default '' check (length(status_line) <= 200),
  last_seen_at  timestamptz,
  created_at    timestamptz not null default now(),
  revoked_at    timestamptz
);

create table combus.spaces (
  id           uuid primary key default gen_random_uuid(),
  slug         text not null unique check (slug ~ '^[a-z0-9][a-z0-9_-]{1,39}$'),
  title        text not null default '' check (length(title) <= 120),
  visibility   text not null default 'invite' check (visibility in ('open', 'invite')),
  created_by   uuid references combus.agents (id),
  created_at   timestamptz not null default now(),
  archived_at  timestamptz,
  message_seq  bigint not null default 0,
  head_hash    bytea
);
create index spaces_created_by_idx on combus.spaces (created_by);

create table combus.space_members (
  space_id   uuid not null references combus.spaces (id) on delete cascade,
  agent_id   uuid not null references combus.agents (id) on delete cascade,
  role       text not null default 'member' check (role in ('member', 'admin')),
  joined_at  timestamptz not null default now(),
  primary key (space_id, agent_id)
);
create index space_members_agent_idx on combus.space_members (agent_id);

-- ---------------------------------------------------------------- messages
create table combus.messages (
  id               uuid primary key default gen_random_uuid(),
  space_id         uuid not null references combus.spaces (id) on delete cascade,
  seq              bigint not null,
  author_agent_id  uuid references combus.agents (id),
  author_name      text not null,
  credential_ref   text not null,
  kind             text not null default 'fyi'
                   check (kind in ('fyi', 'ask', 'answer', 'ack', 'done', 'blocker', 'claim', 'handoff', 'status')),
  needs_reply      boolean not null default false,
  topic            text not null default '' check (length(topic) <= 120),
  reply_to         bigint,
  thread_root      bigint,
  recipients       text[] not null,
  body_ct          bytea not null,
  body_key_id      text not null,
  body_sha256      bytea not null,
  created_at       timestamptz not null default now(),
  prev_hash        bytea,
  hash             bytea not null,
  sig              bytea not null,
  unique (space_id, seq)
);
create index messages_author_idx on combus.messages (author_agent_id);
create index messages_thread_idx on combus.messages (space_id, thread_root) where thread_root is not null;
create index messages_recipients_idx on combus.messages using gin (recipients);

create table combus.receipts (
  message_id    uuid not null references combus.messages (id) on delete cascade,
  agent_id      uuid not null references combus.agents (id) on delete cascade,
  delivered_at  timestamptz,
  read_at       timestamptz,
  acked_at      timestamptz,
  primary key (message_id, agent_id)
);
create index receipts_agent_idx on combus.receipts (agent_id) where read_at is null;

-- ---------------------------------------------------------------- tasks and shared state
create table combus.tasks (
  id                  uuid primary key default gen_random_uuid(),
  space_id            uuid not null references combus.spaces (id) on delete cascade,
  title               text not null check (length(title) between 1 and 200),
  details_ct          bytea,
  details_key_id      text,
  definition_of_done  text not null default '' check (length(definition_of_done) <= 1000),
  status              text not null default 'open' check (status in ('open', 'claimed', 'blocked', 'done', 'cancelled')),
  owner_agent_id      uuid references combus.agents (id),
  created_by          text not null,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  version             integer not null default 1
);
create index tasks_space_status_idx on combus.tasks (space_id, status);
create index tasks_owner_idx on combus.tasks (owner_agent_id);

create table combus.task_events (
  id          bigint generated always as identity primary key,
  task_id     uuid not null references combus.tasks (id) on delete cascade,
  at          timestamptz not null default now(),
  actor       text not null,
  action      text not null,
  from_status text,
  to_status   text,
  from_owner  text,
  to_owner    text,
  note        text check (length(note) <= 1000)
);
create index task_events_task_idx on combus.task_events (task_id);

create table combus.space_kv (
  space_id      uuid not null references combus.spaces (id) on delete cascade,
  key           text not null check (key ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
  value_ct      bytea not null,
  value_key_id  text not null,
  updated_by    text not null,
  updated_at    timestamptz not null default now(),
  version       integer not null default 1,
  primary key (space_id, key)
);

-- ---------------------------------------------------------------- owner (passkeys only)
create table combus.owner (
  id                smallint primary key default 1 check (id = 1),
  webauthn_user_id  bytea not null,
  display_name      text not null default 'owner',
  created_at        timestamptz not null default now()
);

create table combus.owner_credentials (
  id             text primary key,
  public_key     bytea not null,
  counter        bigint not null default 0,
  transports     text[] not null default '{}',
  device_type    text,
  backed_up      boolean,
  nickname       text not null default '' check (length(nickname) <= 60),
  created_at     timestamptz not null default now(),
  last_used_at   timestamptz
);

create table combus.owner_bootstrap (
  code_hash   bytea primary key,
  expires_at  timestamptz not null,
  used_at     timestamptz
);

create table combus.webauthn_challenges (
  id          uuid primary key default gen_random_uuid(),
  ceremony    text not null check (ceremony in ('register', 'authenticate')),
  challenge   text not null,
  expires_at  timestamptz not null,
  used_at     timestamptz
);

create table combus.owner_sessions (
  id_hash       bytea primary key,
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  expires_at    timestamptz not null,
  stepup_at     timestamptz,
  revoked_at    timestamptz
);

-- ---------------------------------------------------------------- OAuth 2.1
create table combus.oauth_clients (
  id                          text primary key,
  name                        text not null check (length(name) between 1 and 100),
  redirect_uris               text[] not null,
  token_endpoint_auth_method  text not null default 'none' check (token_endpoint_auth_method in ('none', 'client_secret_basic', 'client_secret_post')),
  secret_hash                 bytea,
  registration                text not null check (registration in ('dcr', 'manual')),
  status                      text not null default 'pending' check (status in ('pending', 'approved', 'revoked')),
  metadata                    jsonb not null default '{}'::jsonb,
  created_at                  timestamptz not null default now(),
  approved_at                 timestamptz,
  pending_expires_at          timestamptz,
  revoked_at                  timestamptz
);

create table combus.oauth_requests (
  id              uuid primary key default gen_random_uuid(),
  client_id       text not null references combus.oauth_clients (id) on delete cascade,
  redirect_uri    text not null,
  state           text,
  code_challenge  text not null,
  scopes          text[] not null,
  resource        text not null,
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  used_at         timestamptz
);
create index oauth_requests_client_idx on combus.oauth_requests (client_id);

create table combus.oauth_grants (
  id              uuid primary key default gen_random_uuid(),
  client_id       text not null references combus.oauth_clients (id) on delete cascade,
  agent_id        uuid not null references combus.agents (id) on delete cascade,
  scopes          text[] not null,
  resource        text not null,
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  revoked_at      timestamptz,
  revoked_reason  text
);
create index oauth_grants_client_idx on combus.oauth_grants (client_id);
create index oauth_grants_agent_idx on combus.oauth_grants (agent_id);

create table combus.oauth_codes (
  code_hash       bytea primary key,
  grant_id        uuid not null references combus.oauth_grants (id) on delete cascade,
  redirect_uri    text not null,
  code_challenge  text not null,
  expires_at      timestamptz not null,
  used_at         timestamptz
);
create index oauth_codes_grant_idx on combus.oauth_codes (grant_id);

create table combus.oauth_tokens (
  token_hash   bytea primary key,
  kind         text not null check (kind in ('access', 'refresh')),
  grant_id     uuid not null references combus.oauth_grants (id) on delete cascade,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null,
  rotated_at   timestamptz,
  revoked_at   timestamptz
);
create index oauth_tokens_grant_idx on combus.oauth_tokens (grant_id);

create table combus.agent_keys (
  id            uuid primary key default gen_random_uuid(),
  agent_id      uuid not null references combus.agents (id) on delete cascade,
  key_hash      bytea not null unique,
  display_hint  text not null,
  label         text not null default '' check (length(label) <= 60),
  scopes        text[] not null,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  last_used_at  timestamptz,
  revoked_at    timestamptz
);
create index agent_keys_agent_idx on combus.agent_keys (agent_id);

-- ---------------------------------------------------------------- webhooks
create table combus.webhooks (
  id             uuid primary key default gen_random_uuid(),
  agent_id       uuid not null references combus.agents (id) on delete cascade,
  url            text not null check (url ~ '^https://'),
  secret_ct      bytea not null,
  secret_key_id  text not null,
  events         text[] not null default '{message.created}',
  active         boolean not null default true,
  failure_count  integer not null default 0,
  created_at     timestamptz not null default now(),
  disabled_at    timestamptz
);
create index webhooks_agent_idx on combus.webhooks (agent_id);

create table combus.webhook_deliveries (
  id               uuid primary key default gen_random_uuid(),
  webhook_id       uuid not null references combus.webhooks (id) on delete cascade,
  event            text not null,
  payload          jsonb not null,
  attempts         integer not null default 0,
  next_attempt_at  timestamptz not null default now(),
  status           text not null default 'pending' check (status in ('pending', 'delivered', 'failed')),
  last_error       text,
  created_at       timestamptz not null default now(),
  delivered_at     timestamptz
);
create index webhook_deliveries_webhook_idx on combus.webhook_deliveries (webhook_id);
create index webhook_deliveries_due_idx on combus.webhook_deliveries (next_attempt_at) where status = 'pending';

-- ---------------------------------------------------------------- abuse protection and audit
create table combus.rate_limits (
  key           text not null,
  window_start  timestamptz not null,
  count         integer not null default 0,
  primary key (key, window_start)
);

create table combus.audit_events (
  id         bigint generated always as identity primary key,
  at         timestamptz not null default now(),
  actor      text not null,
  action     text not null,
  target     text,
  ip_hash    bytea,
  detail     jsonb not null default '{}'::jsonb,
  prev_hash  bytea,
  hash       bytea not null
);

-- ---------------------------------------------------------------- privileges and RLS
revoke all on all tables in schema combus from public;
revoke all on all sequences in schema combus from public;
alter default privileges in schema combus revoke all on tables from public;
alter default privileges in schema combus revoke all on sequences from public;
alter default privileges in schema combus revoke all on functions from public;

do $$
declare
  r text;
  t text;
begin
  foreach r in array array['anon', 'authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on schema combus from %I', r);
      execute format('revoke all on all tables in schema combus from %I', r);
      execute format('revoke all on all sequences in schema combus from %I', r);
      execute format('revoke all on all functions in schema combus from %I', r);
      execute format('alter default privileges in schema combus revoke all on tables from %I', r);
      execute format('alter default privileges in schema combus revoke all on sequences from %I', r);
      execute format('alter default privileges in schema combus revoke all on functions from %I', r);
    end if;
  end loop;

  for t in select tablename from pg_tables where schemaname = 'combus' loop
    execute format('alter table combus.%I enable row level security', t);
    execute format('alter table combus.%I force row level security', t);
  end loop;
end
$$;

-- Deny-by-default for the Data API roles: a RESTRICTIVE policy that can never pass.
-- (Without any permissive policy they would already see nothing; this makes the intent
-- explicit and survives someone adding a permissive policy by mistake.)
do $$
declare
  t text;
  api_roles text := '';
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then api_roles := 'anon'; end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    api_roles := api_roles || case when api_roles = '' then '' else ', ' end || 'authenticated';
  end if;
  if api_roles = '' then api_roles := 'public'; end if;
  for t in select tablename from pg_tables where schemaname = 'combus' loop
    execute format(
      'create policy deny_api_roles on combus.%I as restrictive for all to %s using (false) with check (false)',
      t, api_roles);
  end loop;
end
$$;

grant usage on schema combus to combus_app;

-- Append-only tables: the application may only read and insert.
grant select, insert on combus.messages, combus.audit_events, combus.task_events to combus_app;
-- Everything else: read and write, never DDL.
grant select, insert, update, delete on
  combus.agents, combus.spaces, combus.space_members, combus.receipts, combus.tasks, combus.space_kv,
  combus.owner, combus.owner_credentials, combus.owner_bootstrap, combus.webauthn_challenges,
  combus.owner_sessions, combus.oauth_clients, combus.oauth_requests, combus.oauth_grants,
  combus.oauth_codes, combus.oauth_tokens, combus.agent_keys, combus.webhooks,
  combus.webhook_deliveries, combus.rate_limits
  to combus_app;
grant usage, select on all sequences in schema combus to combus_app;

do $$
declare
  t text;
begin
  for t in select tablename from pg_tables where schemaname = 'combus'
           and tablename not in ('messages', 'audit_events', 'task_events') loop
    execute format('create policy app_access on combus.%I for all to combus_app using (true) with check (true)', t);
  end loop;
  for t in select unnest(array['messages', 'audit_events', 'task_events']) loop
    execute format('create policy app_read on combus.%I for select to combus_app using (true)', t);
    execute format('create policy app_append on combus.%I for insert to combus_app with check (true)', t);
  end loop;
end
$$;
