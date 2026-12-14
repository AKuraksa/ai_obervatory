#!/bin/bash
set -eu
[[ $APP_PASSWORD =~ ^[0-9a-f]{64}$ ]]
psql -v ON_ERROR_STOP=1 --username postgres --dbname observatory <<SQL
CREATE ROLE obs LOGIN PASSWORD '$APP_PASSWORD';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO obs;
SQL
