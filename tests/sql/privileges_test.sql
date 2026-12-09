-- Privilege and RLS checks, run after all migrations against a throwaway database.
-- Every failed check raises an exception, so psql -v ON_ERROR_STOP=1 exits non-zero.
\set ON_ERROR_STOP 1

do $$
declare n int;
begin
  -- every table has RLS enabled and forced
  select count(*) into n from pg_tables t join pg_class c on c.relname = t.tablename
    join pg_namespace ns on ns.oid = c.relnamespace and ns.nspname = t.schemaname
   where t.schemaname = 'combus' and (not c.relrowsecurity or not c.relforcerowsecurity);
  if n > 0 then raise exception 'tables without forced RLS: %', n; end if;

  -- anon/authenticated have no privilege of any kind in the schema
  select count(*) into n from information_schema.role_table_grants
   where table_schema = 'combus' and grantee in ('anon', 'authenticated', 'PUBLIC');
  if n > 0 then raise exception 'API roles hold table grants: %', n; end if;
  if has_schema_privilege('anon', 'combus', 'USAGE') or has_schema_privilege('authenticated', 'combus', 'USAGE') then
    raise exception 'API roles can use schema combus';
  end if;

  -- no functions in the schema (so no SECURITY DEFINER, no mutable search_path)
  select count(*) into n from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace where ns.nspname = 'combus';
  if n > 0 then raise exception 'unexpected functions in combus: %', n; end if;

  -- append-only tables
  if has_table_privilege('combus_app', 'combus.messages', 'UPDATE') or has_table_privilege('combus_app', 'combus.messages', 'DELETE')
     or has_table_privilege('combus_app', 'combus.audit_events', 'UPDATE') or has_table_privilege('combus_app', 'combus.audit_events', 'DELETE') then
    raise exception 'append-only tables are writable';
  end if;

  -- the app role cannot create objects
  if has_schema_privilege('combus_app', 'combus', 'CREATE') then raise exception 'combus_app can CREATE in combus'; end if;

  -- every table has the deny policy for API roles
  select count(*) into n from pg_tables t where t.schemaname = 'combus'
     and not exists (select 1 from pg_policies p where p.schemaname = 'combus' and p.tablename = t.tablename
                     and p.policyname = 'deny_api_roles' and p.permissive = 'RESTRICTIVE');
  if n > 0 then raise exception 'tables without deny policy: %', n; end if;
end
$$;

-- behavioural check as the API role: even with a grant slipped in, RLS returns nothing
set role anon;
do $$
begin
  perform 1 from combus.agents;
  raise exception 'anon could read combus.agents';
exception when insufficient_privilege then null;
end
$$;
reset role;

-- behavioural check as the app role
set role combus_app;
insert into combus.agents (name) values ('priv-check');
do $$
begin
  update combus.messages set topic = 'x';
  raise exception 'combus_app could update messages';
exception when insufficient_privilege then null;
end
$$;
do $$
begin
  create table combus.should_fail (x int);
  raise exception 'combus_app could create a table';
exception when insufficient_privilege then null;
end
$$;
reset role;
select 'privileges_test: ok' as result;
