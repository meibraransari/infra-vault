#!/bin/sh
# Creates the two database roles Infra Vault works with and hands them the existing tables.
# Runs before every migration and can be repeated at any time.
#
#   migrator  owns the schema and changes it (migrations only)
#   app       reads and writes rows; cannot change tables, roles or settings (the running API)
#
# Connects as the administrator given by PGHOST, PGUSER, PGPASSWORD and PGDATABASE.
set -eu

: "${DB_MIGRATOR_PASSWORD:?DB_MIGRATOR_PASSWORD is required}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD is required}"
export DB_MIGRATOR_USER="${DB_MIGRATOR_USER:-infravault_migrator}"
export DB_APP_USER="${DB_APP_USER:-infravault_app}"

for user in "$DB_MIGRATOR_USER" "$DB_APP_USER"; do
  if [ "$user" = "$PGUSER" ]; then
    echo "The database administrator $PGUSER cannot also be the migrator or the app role." >&2
    exit 1
  fi
done

psql --no-psqlrc --quiet --set ON_ERROR_STOP=1 <<'SQL'
\getenv migrator DB_MIGRATOR_USER
\getenv migrator_password DB_MIGRATOR_PASSWORD
\getenv app DB_APP_USER
\getenv app_password DB_APP_PASSWORD
\getenv database PGDATABASE

-- Statements below contain passwords: keep them out of the server log, even when they fail
SET log_min_error_statement = panic;
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET client_min_messages = warning;

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY[:'migrator', :'app']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

ALTER ROLE :"migrator" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
ALTER ROLE :"app" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';

BEGIN;
REVOKE ALL ON DATABASE :"database" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"database" TO :"migrator", :"app";
ALTER SCHEMA public OWNER TO :"migrator";

-- Installations from before the roles existed: everything still belongs to the administrator
SELECT format('ALTER TABLE public.%I OWNER TO %I', c.relname, :'migrator')
FROM pg_class c
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
  AND pg_get_userbyid(c.relowner) <> :'migrator' \gexec

SELECT format('ALTER SEQUENCE public.%I OWNER TO %I', c.relname, :'migrator')
FROM pg_class c
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'
  AND pg_get_userbyid(c.relowner) <> :'migrator' \gexec

SELECT format('ALTER TYPE public.%I OWNER TO %I', t.typname, :'migrator')
FROM pg_type t
WHERE t.typnamespace = 'public'::regnamespace AND t.typtype = 'e'
  AND pg_get_userbyid(t.typowner) <> :'migrator' \gexec

GRANT USAGE ON SCHEMA public TO :"app";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator" IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO :"app";
COMMIT;
SQL

echo "Database roles are ready."
