#!/bin/bash
set -eu
[[ $APP_PASSWORD =~ ^[0-9a-f]{64}$ ]]
psql -v ON_ERROR_STOP=1 --username postgres --dbname observatory <<SQL
SELECT 'CREATE ROLE obs LOGIN PASSWORD ''$APP_PASSWORD''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='obs') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO obs;
SQL
