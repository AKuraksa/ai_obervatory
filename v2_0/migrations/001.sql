-- Run once as the disposable cluster's bootstrap role inside a transaction.
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE ROLE custodian NOLOGIN;
CREATE ROLE verifier LOGIN;
CREATE ROLE reader LOGIN;
CREATE ROLE publisher LOGIN;
GRANT CONNECT ON DATABASE postgres TO verifier, reader, publisher;
CREATE SCHEMA vault AUTHORIZATION custodian;
CREATE SCHEMA reports AUTHORIZATION custodian;
SET LOCAL ROLE custodian;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TABLE vault.boundary(singleton boolean PRIMARY KEY CHECK(singleton), today int NOT NULL);
INSERT INTO vault.boundary VALUES(true,20000);
-- Commitments bind witnesses to one secret even across verifier restarts.
CREATE TABLE vault.day_guard(d int PRIMARY KEY, commitment bytea NOT NULL UNIQUE CHECK(length(commitment)=32));
CREATE FUNCTION vault.today() RETURNS int LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$SELECT today FROM vault.boundary$$;
CREATE FUNCTION vault.plan(next_day int) RETURNS TABLE(d int) LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM 1 FROM vault.boundary WHERE today<=next_day AND next_day<=100000 FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'clock'; END IF;
 RETURN QUERY SELECT g.d FROM vault.day_guard g UNION SELECT a.d FROM vault.staging a;
END $$;
CREATE TABLE vault.member(
 kid text PRIMARY KEY CHECK(length(kid)=43), scope int NOT NULL CHECK(scope IN (1,2)),
 mask bigint NOT NULL CHECK(mask>0), start_day int NOT NULL, end_day int NOT NULL,
 revoked boolean NOT NULL DEFAULT false, high bigint NOT NULL DEFAULT 0,
 digest bytea CHECK(length(digest)=32), last_day int, CHECK(start_day<=end_day)
);
-- The cell vector is scope, service, metric, detail, size and state.
CREATE TABLE vault.staging(
 d int, c int[], total bigint NOT NULL CHECK(total>0), eligible boolean NOT NULL DEFAULT false,
 PRIMARY KEY(d,c), CHECK(cardinality(c)=6)
);
CREATE TABLE vault.witness(
 d int, c int[], token bytea CHECK(length(token)=32),
 PRIMARY KEY(d,c,token), FOREIGN KEY(d,c) REFERENCES vault.staging ON DELETE CASCADE
);
CREATE TABLE vault.released(
 d int,c int[],total bigint NOT NULL CHECK(total>0), PRIMARY KEY(d,c)
);
CREATE VIEW reports.closed WITH (security_barrier=true) AS SELECT d,c,total FROM vault.released;
GRANT USAGE ON SCHEMA reports TO reader;
GRANT SELECT ON reports.closed TO reader;
GRANT USAGE ON SCHEMA vault TO verifier, publisher;

CREATE FUNCTION vault.apply(k text, sc int, bits bigint, obs int, seq bigint, dig bytea,
 vals int[], tokens bytea[], seal bytea) RETURNS text LANGUAGE plpgsql STRICT SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 t int; m vault.member%ROWTYPE; i int; j int; c1 int[]; prev int[];
 s int; metric int; detail int; size_id int; state_id int; n int; ready boolean;
BEGIN
 SELECT today INTO STRICT t FROM vault.boundary FOR SHARE;
 IF obs NOT BETWEEN t-8 AND t THEN RAISE EXCEPTION 'day' USING ERRCODE='AO001'; END IF;
 IF NOT EXISTS(SELECT FROM vault.day_guard g WHERE g.d=obs AND g.commitment=seal)
 THEN RAISE EXCEPTION 'key' USING ERRCODE='AO005'; END IF;
 IF seq NOT BETWEEN 1 AND 9007199254740991
 OR length(dig)<>32 OR cardinality(tokens) NOT BETWEEN 1 AND 100
 OR cardinality(vals)<>6*cardinality(tokens) OR array_lower(vals,1)<>1 OR array_lower(tokens,1)<>1
 OR array_ndims(vals)<>1 OR array_ndims(tokens)<>1 OR array_position(vals,NULL) IS NOT NULL
 OR array_position(tokens,NULL) IS NOT NULL THEN RAISE EXCEPTION 'invalid'; END IF;
 SELECT * INTO m FROM vault.member WHERE kid=k FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'membership' USING ERRCODE='AO006'; END IF;
 IF m.revoked THEN RAISE EXCEPTION 'revoked' USING ERRCODE='AO002'; END IF;
 IF seq<m.high THEN RAISE EXCEPTION 'sequence' USING ERRCODE='AO003'; END IF;
 IF sc<>m.scope OR bits<>m.mask OR obs<m.start_day OR t>m.end_day
 THEN RAISE EXCEPTION 'denied'; END IF;
 IF seq=m.high THEN
   IF m.digest IS DISTINCT FROM dig OR m.last_day IS DISTINCT FROM obs THEN RAISE EXCEPTION 'conflict' USING ERRCODE='AO004'; END IF;
   RETURN 'replayed';
 END IF;
 FOR i IN 1..cardinality(tokens) LOOP
   j:=6*(i-1);
   s:=vals[j+1]; metric:=vals[j+2]; detail:=vals[j+3]; size_id:=vals[j+4]; state_id:=vals[j+5]; n:=vals[j+6];
   c1:=ARRAY[sc,s,metric,detail,size_id,state_id];
   IF length(tokens[i])<>32 OR n NOT BETWEEN 1 AND 1000 OR c1<=prev OR s NOT BETWEEN 1 AND 34
   OR (bits & (1::bigint << (s-1)))=0 OR NOT (
    (sc=1 AND s BETWEEN 1 AND 6 AND (
       (metric IN (1,2) AND detail=0 AND size_id=0 AND state_id=0)
       OR (metric=3 AND detail BETWEEN 1 AND 6 AND size_id=0 AND state_id BETWEEN 1 AND 5)
       OR (metric BETWEEN 4 AND 7 AND detail BETWEEN 1 AND 12 AND size_id BETWEEN 1 AND 6 AND state_id=0)))
    OR (sc=2 AND detail=0 AND size_id=0 AND state_id=0 AND (
       (s BETWEEN 11 AND 18 AND metric IN (10,11)) OR (s BETWEEN 21 AND 23 AND metric=12)
       OR (s BETWEEN 31 AND 34 AND metric=13)))
   ) THEN RAISE EXCEPTION 'cell'; END IF;
   prev:=c1;
   INSERT INTO vault.staging AS a(d,c,total) VALUES(obs,c1,n)
     ON CONFLICT(d,c) DO UPDATE SET total=a.total+excluded.total RETURNING eligible INTO ready;
   IF NOT ready THEN
     IF (SELECT count(*) FROM vault.witness WHERE d=obs AND c=c1)=4 AND
       NOT EXISTS(SELECT FROM vault.witness WHERE d=obs AND c=c1 AND token=tokens[i]) THEN
       UPDATE vault.staging SET eligible=true WHERE d=obs AND c=c1;
       DELETE FROM vault.witness WHERE d=obs AND c=c1;
     ELSE
       INSERT INTO vault.witness VALUES(obs,c1,tokens[i]) ON CONFLICT DO NOTHING;
     END IF;
   END IF;
 END LOOP;
 UPDATE vault.member SET high=seq,digest=dig,last_day=obs WHERE kid=k;
 RETURN 'applied';
END $$;
CREATE FUNCTION vault.advance(next_day int, days int[], seals bytea[]) RETURNS void LANGUAGE plpgsql STRICT SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$
DECLARE t int;
BEGIN
 SELECT today INTO STRICT t FROM vault.boundary FOR UPDATE;
 IF next_day<t OR next_day>100000 THEN RAISE EXCEPTION 'clock'; END IF;
 IF cardinality(days)<>cardinality(seals) OR cardinality(days)>18 OR
   (SELECT count(DISTINCT value) FROM unnest(days) value)<>cardinality(days)
 THEN RAISE EXCEPTION 'plan'; END IF;
 INSERT INTO vault.day_guard(d,commitment)
 SELECT x.d,x.seal FROM unnest(days,seals) x(d,seal)
 WHERE x.d BETWEEN next_day-8 AND next_day
 AND NOT EXISTS(SELECT FROM vault.staging a WHERE a.d=x.d)
 ON CONFLICT(d) DO NOTHING;
 UPDATE vault.boundary SET today=next_day;
 INSERT INTO vault.released SELECT d,c,total FROM vault.staging
   WHERE eligible AND d<=next_day-9 AND d>next_day-30
 AND EXISTS(SELECT FROM vault.day_guard g JOIN unnest(days,seals) x(d,seal)
 ON g.d=x.d AND g.commitment=x.seal WHERE g.d=vault.staging.d);
 DELETE FROM vault.day_guard WHERE d<=next_day-9;
 DELETE FROM vault.staging WHERE d<=next_day-9;
 DELETE FROM vault.released WHERE d<=next_day-30;
 UPDATE vault.member SET digest=NULL,last_day=NULL WHERE last_day<=next_day-9 OR end_day<next_day;
 DELETE FROM vault.member WHERE end_day<next_day-9;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA vault FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vault.apply(text,int,bigint,int,bigint,bytea,int[],bytea[],bytea) TO verifier;
GRANT EXECUTE ON FUNCTION vault.today() TO verifier;
GRANT EXECUTE ON FUNCTION vault.advance(int,int[],bytea[]),vault.plan(int) TO publisher;
RESET ROLE;
