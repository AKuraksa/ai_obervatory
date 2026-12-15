-- New dedicated database only, immediately after 001. No M03 grants.
CREATE ROLE registrar LOGIN;
GRANT CONNECT ON DATABASE postgres TO registrar;
CREATE SCHEMA inventory AUTHORIZATION custodian;
SET LOCAL ROLE custodian;
CREATE TABLE inventory.invites(digest bytea PRIMARY KEY CHECK(length(digest)=32), until_at timestamptz NOT NULL);
CREATE TABLE inventory.pending(kid text PRIMARY KEY CHECK(length(kid)=43),pk bytea NOT NULL CHECK(length(pk)=65),until_at timestamptz NOT NULL);
CREATE TABLE inventory.station(kid text PRIMARY KEY CHECK(length(kid)=43),
  label text UNIQUE NOT NULL CHECK(label ~ '^[A-Z0-9][A-Z0-9_-]{0,31}$'), expires int NOT NULL);
CREATE TABLE vault.permit(kid text PRIMARY KEY, credential bytea NOT NULL);
CREATE FUNCTION inventory.register(id text, asset text, first_day int, last_day int, signed_grant bytea)
RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 DELETE FROM inventory.pending WHERE kid=id AND until_at>clock_timestamp();
 IF NOT FOUND OR first_day<>vault.today() OR last_day<>first_day+364 THEN RAISE EXCEPTION 'approval'; END IF;
 INSERT INTO inventory.station VALUES(id,asset,last_day);
 INSERT INTO vault.member(kid,scope,mask,start_day,end_day) VALUES(id,2,168960,first_day,last_day);
 INSERT INTO vault.permit VALUES(id,signed_grant);
END $$;
CREATE VIEW inventory.approved AS SELECT kid,credential FROM vault.permit;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA inventory FROM PUBLIC;
GRANT USAGE ON SCHEMA inventory TO registrar;
GRANT SELECT, INSERT, DELETE ON inventory.invites, inventory.pending TO registrar;
GRANT SELECT ON inventory.station,inventory.approved TO registrar;
GRANT SELECT ON vault.permit TO verifier;
GRANT EXECUTE ON FUNCTION inventory.register(text,text,int,int,bytea) TO registrar;
RESET ROLE;
ALTER ROLE reader SET default_transaction_read_only=on;
