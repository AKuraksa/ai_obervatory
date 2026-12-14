CREATE TABLE IF NOT EXISTS sensors(
 handle text PRIMARY KEY, module text NOT NULL, last_day date, revoked boolean NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS receipts(
 handle text REFERENCES sensors, uuid uuid, digest text NOT NULL, day date NOT NULL, PRIMARY KEY(handle,uuid));
CREATE INDEX IF NOT EXISTS expiry ON receipts(day);
CREATE TABLE IF NOT EXISTS daily(
 day date, module text, service text, kind text, source text, detail text, size text, state text, confidence text,
 n bigint NOT NULL DEFAULT 1, PRIMARY KEY(day,module,service,kind,source,detail,size,state,confidence));
CREATE TABLE IF NOT EXISTS operations(
 at_time timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL, target text);
CREATE TABLE IF NOT EXISTS migrations(version integer PRIMARY KEY);
INSERT INTO migrations VALUES(1) ON CONFLICT DO NOTHING;
ALTER TABLE daily ADD COLUMN IF NOT EXISTS contributors text[] NOT NULL DEFAULT '{}';
INSERT INTO migrations VALUES(2) ON CONFLICT DO NOTHING;

-- Additive inventory only. Compatible with older senders and schema-2 receivers.
ALTER TABLE sensors ADD COLUMN IF NOT EXISTS hostname varchar(63);
ALTER TABLE sensors ADD COLUMN IF NOT EXISTS named_at bigint;
