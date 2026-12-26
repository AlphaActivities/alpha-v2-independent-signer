-- DORMANT BOOTSTRAP REVIEW CANDIDATE. Not an approved migration.
-- No runtime identity, activation, provider quota assertion, or execution authority.
-- Requires a distinct source-bound owner decision before any live application.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
SET LOCAL createrole_self_grant = '';
SELECT pg_advisory_xact_lock(1840098019, 36);
DO $$
BEGIN
  IF current_setting('server_version_num')::int < 160000 THEN
    RAISE EXCEPTION 'PostgreSQL 16 or later required';
  END IF;
  IF current_user <> session_user OR NOT EXISTS(
    SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolcreaterole OR rolsuper)
  ) OR NOT has_database_privilege(current_user,current_database(),'CREATE') THEN
    RAISE EXCEPTION 'dedicated migration principal required';
  END IF;
  IF EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='engine_v2_mike_capacity')
    OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN (
      'mike_capacity_owner_review','mike_capacity_telemetry_review',
      'mike_capacity_reservation_review','mike_capacity_accounting_review'
    )) THEN RAISE EXCEPTION 'capacity namespace or role collision'; END IF;
END $$;
CREATE ROLE mike_capacity_owner_review NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE mike_capacity_telemetry_review NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE mike_capacity_reservation_review NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE mike_capacity_accounting_review NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
-- PostgreSQL 16+ non-superuser role creators receive ADMIN-only membership.
-- Temporarily grant SET to the migration principal solely for object ownership setup.
GRANT mike_capacity_owner_review TO CURRENT_USER WITH SET TRUE, INHERIT FALSE;
CREATE SCHEMA engine_v2_mike_capacity AUTHORIZATION mike_capacity_owner_review;
SET LOCAL ROLE mike_capacity_owner_review;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TABLE engine_v2_mike_capacity.batch (
  id text PRIMARY KEY, pin text NOT NULL, observed_at timestamptz NOT NULL,
  valid_until timestamptz NOT NULL, period_start timestamptz NOT NULL, usage jsonb NOT NULL
);
CREATE TABLE engine_v2_mike_capacity.state (
  singleton boolean PRIMARY KEY CHECK(singleton),
  pin text CHECK(pin ~ '^[a-f0-9]{64}$'),
  batch_id text REFERENCES engine_v2_mike_capacity.batch(id),
  enabled boolean NOT NULL DEFAULT false,
  retired boolean NOT NULL DEFAULT false,
  CHECK(NOT enabled OR (pin IS NOT NULL AND NOT retired)),
  CHECK(batch_id IS NULL OR pin IS NOT NULL)
);
INSERT INTO engine_v2_mike_capacity.state(singleton) VALUES(true);
CREATE TABLE engine_v2_mike_capacity.reservation (
  id text PRIMARY KEY, estimate jsonb NOT NULL,
  batch_id text NOT NULL REFERENCES engine_v2_mike_capacity.batch(id),
  created_at timestamptz NOT NULL, terminal_digest text,
  terminal_at timestamptz, covered_at timestamptz, settled_at timestamptz
);
ALTER TABLE engine_v2_mike_capacity.batch ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.batch FORCE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.state ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.state FORCE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.reservation ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.reservation FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON engine_v2_mike_capacity.batch TO mike_capacity_owner_review USING(true) WITH CHECK(true);
CREATE POLICY owner_only ON engine_v2_mike_capacity.state TO mike_capacity_owner_review USING(true) WITH CHECK(true);
CREATE POLICY owner_only ON engine_v2_mike_capacity.reservation TO mike_capacity_owner_review USING(true) WITH CHECK(true);

CREATE FUNCTION engine_v2_mike_capacity.caps() RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp
AS $$ SELECT '{"databaseBytes":400000000,"storageBytes":800000000,"requests":80000,"workflowSteps":2400,"browserMs":480000}'::jsonb $$;
CREATE FUNCTION engine_v2_mike_capacity.valid_amounts(p jsonb, positive boolean) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE k text; cap jsonb; v text;
BEGIN
  IF p IS NULL OR jsonb_typeof(p) <> 'object' THEN RETURN false; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p)) <> 5 THEN RETURN false; END IF;
  FOR k,cap IN SELECT key,value FROM jsonb_each(engine_v2_mike_capacity.caps()) LOOP
    IF jsonb_typeof(p->k) IS DISTINCT FROM 'number' THEN RETURN false; END IF;
    v := p->>k;
    IF v !~ '^[0-9]{1,12}$' THEN RETURN false; END IF;
    IF v::numeric > cap::text::numeric OR (positive AND v::numeric=0) THEN RETURN false; END IF;
  END LOOP;
  RETURN true;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.lock_state() RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'capacity isolation requires read committed'; END IF;
  PERFORM 1 FROM engine_v2_mike_capacity.state WHERE singleton FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'missing capacity state'; END IF;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.fresh_at(t timestamptz) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM engine_v2_mike_capacity.state s JOIN engine_v2_mike_capacity.batch b ON s.batch_id=b.id
  WHERE s.singleton AND s.enabled AND NOT s.retired AND b.pin=s.pin AND b.observed_at<=t AND b.observed_at>=t-interval '60 seconds'
  AND b.valid_until>t AND b.period_start=date_trunc('day',t,'UTC'))
$$;
CREATE FUNCTION engine_v2_mike_capacity.room(p jsonb,t timestamptz) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE k text; cap jsonb; u jsonb; held numeric;
BEGIN
  IF NOT engine_v2_mike_capacity.fresh_at(t) THEN RETURN false; END IF;
  SELECT b.usage INTO STRICT u FROM engine_v2_mike_capacity.state s JOIN engine_v2_mike_capacity.batch b ON s.batch_id=b.id WHERE s.singleton;
  FOR k,cap IN SELECT key,value FROM jsonb_each(engine_v2_mike_capacity.caps()) LOOP
    SELECT coalesce(sum((estimate->>k)::numeric),0) INTO held FROM engine_v2_mike_capacity.reservation WHERE settled_at IS NULL;
    IF (u->>k)::numeric+held+(p->>k)::numeric>cap::text::numeric THEN RETURN false; END IF;
  END LOOP;
  RETURN true;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.publish_batch(p_id text,p_pin text,p_observed timestamptz,p_valid timestamptz,p_period timestamptz,p_usage jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; expected text; previous timestamptz; available boolean;
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state();
  t:=clock_timestamp();
  SELECT s.pin,b.observed_at,s.enabled AND NOT s.retired INTO expected,previous,available FROM engine_v2_mike_capacity.state s LEFT JOIN engine_v2_mike_capacity.batch b ON s.batch_id=b.id WHERE s.singleton;
  IF available IS DISTINCT FROM true OR expected IS NULL OR p_id IS NULL OR p_id !~ '^[a-f0-9]{64}$' OR p_pin IS DISTINCT FROM expected OR p_observed IS NULL OR p_valid IS NULL OR p_period IS NULL
    OR p_period<>date_trunc('day',t,'UTC') OR p_observed<p_period OR p_observed<t-interval '60 seconds' OR p_observed>t
    OR p_valid<=t OR p_valid>p_observed+interval '60 seconds' OR p_valid>=p_period+interval '24 hours'
    OR (previous IS NOT NULL AND p_observed<=previous) OR NOT engine_v2_mike_capacity.valid_amounts(p_usage,false)
    OR EXISTS(SELECT 1 FROM engine_v2_mike_capacity.batch WHERE id=p_id) THEN RETURN false; END IF;
  -- Future independent activation must separately pin the verified telemetry adapter and provision its isolated identity.
  INSERT INTO engine_v2_mike_capacity.batch VALUES(p_id,p_pin,p_observed,p_valid,p_period,p_usage);
  UPDATE engine_v2_mike_capacity.state SET batch_id=p_id WHERE singleton;
  RETURN true;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.reserve(p_id text,p_estimate jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; bid text;
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state(); t:=clock_timestamp();
  IF p_id IS NULL OR p_id !~ '^mike-[a-f0-9]{64}$' OR NOT engine_v2_mike_capacity.valid_amounts(p_estimate,true)
    OR EXISTS(SELECT 1 FROM engine_v2_mike_capacity.reservation WHERE id=p_id)
    OR NOT engine_v2_mike_capacity.room(p_estimate,t) THEN RETURN false; END IF;
  SELECT batch_id INTO STRICT bid FROM engine_v2_mike_capacity.state WHERE singleton;
  INSERT INTO engine_v2_mike_capacity.reservation(id,estimate,batch_id,created_at) VALUES(p_id,p_estimate,bid,t);
  RETURN true;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.resume(p_id text,p_estimate jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state(); t:=clock_timestamp();
  RETURN engine_v2_mike_capacity.valid_amounts(p_estimate,true) AND EXISTS(
    SELECT 1 FROM engine_v2_mike_capacity.reservation WHERE id=p_id AND estimate=p_estimate AND settled_at IS NULL AND terminal_digest IS NULL)
    AND engine_v2_mike_capacity.room('{"databaseBytes":0,"storageBytes":0,"requests":0,"workflowSteps":0,"browserMs":0}',t);
END $$;
CREATE FUNCTION engine_v2_mike_capacity.lookup(p_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r engine_v2_mike_capacity.reservation%ROWTYPE;
BEGIN
  IF p_id IS NULL OR p_id !~ '^mike-[a-f0-9]{64}$' THEN RETURN NULL; END IF;
  SELECT * INTO r FROM engine_v2_mike_capacity.reservation WHERE id=p_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('requestId',p_id,'state','absent'); END IF;
  RETURN jsonb_build_object('requestId',p_id,'state',CASE WHEN r.settled_at IS NOT NULL THEN 'settled' WHEN r.terminal_digest IS NOT NULL THEN 'terminal' ELSE 'held' END,'estimate',r.estimate);
END $$;
CREATE FUNCTION engine_v2_mike_capacity.record_terminal(p_id text,p_digest text,p_terminal timestamptz,p_covered timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; r engine_v2_mike_capacity.reservation%ROWTYPE;
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state(); t:=clock_timestamp();
  SELECT * INTO r FROM engine_v2_mike_capacity.reservation WHERE id=p_id;
  IF NOT FOUND OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$' OR p_terminal IS NULL OR p_covered IS NULL
    OR p_terminal<r.created_at OR p_covered<p_terminal OR p_covered>t THEN RETURN false; END IF;
  IF r.terminal_digest IS NOT NULL THEN RETURN r.terminal_digest=p_digest AND r.terminal_at=p_terminal AND r.covered_at=p_covered; END IF;
  UPDATE engine_v2_mike_capacity.reservation SET terminal_digest=p_digest,terminal_at=p_terminal,covered_at=p_covered WHERE id=p_id;
  RETURN true;
END $$;
CREATE FUNCTION engine_v2_mike_capacity.settle(p_id text,p_digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; r engine_v2_mike_capacity.reservation%ROWTYPE; observed timestamptz;
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state(); t:=clock_timestamp();
  SELECT * INTO r FROM engine_v2_mike_capacity.reservation WHERE id=p_id;
  IF NOT FOUND OR r.terminal_digest IS NULL OR p_digest IS DISTINCT FROM r.terminal_digest THEN RETURN false; END IF;
  IF r.settled_at IS NOT NULL THEN RETURN true; END IF;
  IF NOT engine_v2_mike_capacity.fresh_at(t) THEN RETURN false; END IF;
  SELECT b.observed_at INTO STRICT observed FROM engine_v2_mike_capacity.state s JOIN engine_v2_mike_capacity.batch b ON s.batch_id=b.id WHERE s.singleton;
  IF observed<r.covered_at THEN RETURN false; END IF;
  UPDATE engine_v2_mike_capacity.reservation SET settled_at=t WHERE id=p_id;
  RETURN true;
END $$;
-- Owner-only retirement, serialized against all mutating functions. No re-enable function.
-- Keep the pin, batch, reservations and terminal records for investigation.
CREATE FUNCTION engine_v2_mike_capacity.retire() RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM engine_v2_mike_capacity.lock_state();
  UPDATE engine_v2_mike_capacity.state SET enabled=false, retired=true WHERE singleton;
END $$;
REVOKE ALL ON SCHEMA engine_v2_mike_capacity FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA engine_v2_mike_capacity FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA engine_v2_mike_capacity FROM PUBLIC;
GRANT USAGE ON SCHEMA engine_v2_mike_capacity TO mike_capacity_telemetry_review,mike_capacity_reservation_review,mike_capacity_accounting_review;
GRANT EXECUTE ON FUNCTION engine_v2_mike_capacity.publish_batch(text,text,timestamptz,timestamptz,timestamptz,jsonb) TO mike_capacity_telemetry_review;
GRANT EXECUTE ON FUNCTION engine_v2_mike_capacity.reserve(text,jsonb),engine_v2_mike_capacity.resume(text,jsonb),engine_v2_mike_capacity.lookup(text) TO mike_capacity_reservation_review;
GRANT EXECUTE ON FUNCTION engine_v2_mike_capacity.record_terminal(text,text,timestamptz,timestamptz),engine_v2_mike_capacity.settle(text,text) TO mike_capacity_accounting_review;
RESET ROLE;
-- Revoke only our temporary grant, not the bootstrap superuser's ADMIN-only grant.
REVOKE SET OPTION FOR mike_capacity_owner_review FROM CURRENT_USER;
DO $$
BEGIN
  IF EXISTS(
    SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid
    WHERE r.rolname IN ('mike_capacity_owner_review','mike_capacity_telemetry_review',
      'mike_capacity_reservation_review','mike_capacity_accounting_review')
      AND (m.member<>(SELECT oid FROM pg_roles WHERE rolname=current_user)
        OR m.set_option OR m.inherit_option)
  ) THEN RAISE EXCEPTION 'unexpected runtime membership or privilege'; END IF;
END $$;
COMMIT;
