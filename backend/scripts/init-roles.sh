#!/bin/sh
# First start of a production database: create the roles, then replace their development passwords.
set -eu
psql -v ON_ERROR_STOP=1 -d "$POSTGRES_DB" -f /agentsec/init-db.sql
psql -v ON_ERROR_STOP=1 -d "$POSTGRES_DB" \
  -v owner="$AGENTSEC_OWNER_DB_PASSWORD" -v app="$AGENTSEC_APP_DB_PASSWORD" -v worker="$AGENTSEC_WORKER_DB_PASSWORD" <<'SQL'
ALTER ROLE agentsec_owner PASSWORD :'owner';
ALTER ROLE agentsec_app PASSWORD :'app';
ALTER ROLE agentsec_worker PASSWORD :'worker';
SQL
