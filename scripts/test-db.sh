#!/usr/bin/env bash
# Applies every migration to a fresh throwaway database and runs the SQL privilege checks.
# Needs COMBUS_TEST_ADMIN_URL: a superuser connection to a LOCAL test server (never production).
set -euo pipefail
: "${COMBUS_TEST_ADMIN_URL:?set COMBUS_TEST_ADMIN_URL to a local superuser URL}"
db="combus_test_${1:-sql}"
cd "$(dirname "$0")/.."
psql "$COMBUS_TEST_ADMIN_URL" -qAt -v ON_ERROR_STOP=1 -c "drop database if exists $db" -c "create database $db"
url=$(python3 -c 'import sys,urllib.parse as u; p=u.urlsplit(sys.argv[1]); print(u.urlunsplit(p._replace(path="/"+sys.argv[2])))' "$COMBUS_TEST_ADMIN_URL" "$db")
# Mirror the Supabase API roles so the revokes and policies are exercised.
psql "$url" -qAt -v ON_ERROR_STOP=1 -c "do \$\$ begin if not exists (select 1 from pg_roles where rolname='anon') then create role anon nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticated') then create role authenticated nologin; end if; end \$\$;"
for f in supabase/migrations/*.sql; do psql "$url" -qAt -v ON_ERROR_STOP=1 -f "$f" >/dev/null; done
psql "$url" -qAt -v ON_ERROR_STOP=1 -f tests/sql/privileges_test.sql
