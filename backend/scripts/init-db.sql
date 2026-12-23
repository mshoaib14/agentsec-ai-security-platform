-- Creates the database roles AgentSec uses and hands the current database to the schema owner.
-- Run once per database, as a superuser: psql -d agentsec -f scripts/init-db.sql
--
--   agentsec_owner   owns the schema and runs migrations.
--   agentsec_app     is the API's login. Not a superuser, owns nothing, NOBYPASSRLS: row security always applies.
--   agentsec_worker  is the workers' login. Same limits, fewer grants.
--
-- These passwords are for local development only. Production passwords come from your secret store.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentsec_owner') THEN
    CREATE ROLE agentsec_owner LOGIN PASSWORD 'agentsec_owner' NOSUPERUSER NOCREATEROLE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentsec_app') THEN
    CREATE ROLE agentsec_app LOGIN PASSWORD 'agentsec_app' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentsec_worker') THEN
    CREATE ROLE agentsec_worker LOGIN PASSWORD 'agentsec_worker' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

DO $$
BEGIN
  EXECUTE format('ALTER DATABASE %I OWNER TO agentsec_owner', current_database());
END
$$;
ALTER SCHEMA public OWNER TO agentsec_owner;
