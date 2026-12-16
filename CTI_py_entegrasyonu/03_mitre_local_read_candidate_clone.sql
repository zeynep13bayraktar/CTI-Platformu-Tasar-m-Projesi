-- T156 candidate; only a disposable rehearsal clone; never standalone production installation.
DO $guard$ BEGIN
 IF current_database() !~ '^cti14mr_[0-9a-f]{16}$' OR current_setting('port')<>'55433' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet OR current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'Wrong candidate clone'; END IF;
 IF (SELECT md5(regexp_replace(btrim(prosrc,E' \n\r\t'),'[[:space:]]+',' ','g')) FROM pg_proc WHERE oid='cti.v2_can_read_version(bigint)'::regprocedure) IS DISTINCT FROM '5915eecd2e5bee611cf0c33dfd6b75f1' THEN RAISE EXCEPTION 'Base read function changed'; END IF;
 IF (SELECT count(*) FROM pg_temp.pilot_eligible)<>31795 THEN RAISE EXCEPTION 'Evidence incomplete'; END IF;
 IF EXISTS(SELECT 1 FROM pg_class c WHERE c.oid IN ('cti.data_sources'::regclass,'cti.raw_documents'::regclass,'cti.object_sources'::regclass,'cti.stix_ingestion_items'::regclass,'cti.stix_object_versions'::regclass,'cti.stix_version_conflicts'::regclass,'cti.marking_share_rules'::regclass,'cti.object_markings'::regclass,'cti.object_access_policies'::regclass,'cti.v2_object_restrictions'::regclass,'cti.organizations'::regclass,'cti.v2_common_intel_approvals'::regclass) AND (c.relkind<>'r' OR EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid))) THEN RAISE EXCEPTION 'Partition/inheritance needs separate coverage'; END IF;
END $guard$;
CREATE TEMP TABLE pilot_function_before ON COMMIT DROP AS
 SELECT oid, proname, proowner, proacl, prosecdef, proconfig, provolatile,
        pg_get_functiondef(oid) AS definition
 FROM pg_proc WHERE oid IN (
  'cti.v2_can_read_version(bigint)'::regprocedure,
  'cti.v2_marking_allowed(bigint,bigint,bigint,boolean)'::regprocedure,
  'cti.v2_platform_common_review(bigint)'::regprocedure,
  'cti.v2_grant_marking_clearance(bigint,bigint,text,timestamp with time zone,text,uuid)'::regprocedure,
  'cti.v2_taxii_release_eligible(uuid,bigint,bigint,bigint)'::regprocedure);
CREATE TABLE cti.v2_mitre_local_read_app (
 version_id bigint PRIMARY KEY, payload_sha256 text NOT NULL
);
ALTER TABLE cti.v2_mitre_local_read_app ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_mitre_local_read_app FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_mitre_local_read_app FROM PUBLIC;
GRANT SELECT ON cti.v2_mitre_local_read_app TO cti_security_function_owner;
CREATE POLICY pilot_definer_read ON cti.v2_mitre_local_read_app FOR SELECT TO cti_security_function_owner USING (true);
INSERT INTO cti.v2_mitre_local_read_app(version_id,payload_sha256) SELECT * FROM pg_temp.pilot_eligible;
CREATE TABLE cti.v2_mitre_review_gate_app (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 active boolean NOT NULL,
 reviewed_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL CHECK (valid_until > reviewed_at),
 invalidated_at timestamptz,
 invalidation_reason text,
 CHECK ((active AND invalidated_at IS NULL AND invalidation_reason IS NULL)
     OR (NOT active AND invalidated_at IS NOT NULL AND invalidation_reason IS NOT NULL))
);
ALTER TABLE cti.v2_mitre_review_gate_app ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_mitre_review_gate_app FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_mitre_review_gate_app FROM PUBLIC;
GRANT SELECT ON cti.v2_mitre_review_gate_app TO cti_security_function_owner;
GRANT UPDATE(active,invalidated_at,invalidation_reason) ON cti.v2_mitre_review_gate_app TO cti_security_function_owner;
CREATE POLICY mitre_gate_select_pilot ON cti.v2_mitre_review_gate_app
 FOR SELECT TO cti_security_function_owner USING (true);
CREATE POLICY mitre_gate_invalidate_pilot ON cti.v2_mitre_review_gate_app
 FOR UPDATE TO cti_security_function_owner USING (active) WITH CHECK (NOT active);
CREATE TABLE cti.v2_mitre_review_events_app (
 event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 event_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 db_session_user text NOT NULL,
 active boolean NOT NULL,
 reviewed_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL,
 invalidated_at timestamptz,
 invalidation_reason text
);
ALTER TABLE cti.v2_mitre_review_events_app ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_mitre_review_events_app FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_mitre_review_events_app FROM PUBLIC;
GRANT INSERT ON cti.v2_mitre_review_events_app TO cti_security_function_owner;
CREATE POLICY mitre_events_insert_app ON cti.v2_mitre_review_events_app
 FOR INSERT TO cti_security_function_owner WITH CHECK (db_session_user=session_user::text);
CREATE FUNCTION cti.v2_mitre_review_event_app() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path TO pg_catalog, cti, pg_temp AS $event$
BEGIN
 INSERT INTO cti.v2_mitre_review_events_app(db_session_user,active,reviewed_at,valid_until,invalidated_at,invalidation_reason)
 VALUES(session_user::text,NEW.active,NEW.reviewed_at,NEW.valid_until,NEW.invalidated_at,NEW.invalidation_reason);
 RETURN NULL;
END $event$;
ALTER FUNCTION cti.v2_mitre_review_event_app() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_mitre_review_event_app() FROM PUBLIC;
CREATE TRIGGER v2_mitre_review_event_app AFTER INSERT OR UPDATE ON cti.v2_mitre_review_gate_app
 FOR EACH ROW EXECUTE FUNCTION cti.v2_mitre_review_event_app();
ALTER TABLE cti.v2_mitre_review_gate_app ENABLE ALWAYS TRIGGER v2_mitre_review_event_app;
INSERT INTO cti.v2_mitre_review_gate_app(singleton,active,reviewed_at,valid_until,invalidated_at,invalidation_reason) VALUES(true,false,statement_timestamp(),statement_timestamp()+interval '1 hour',clock_timestamp(),'candidate not approved');
CREATE FUNCTION cti.v2_mitre_invalidate_app() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path TO pg_catalog, cti, pg_temp AS $invalidate$
BEGIN
 UPDATE cti.v2_mitre_review_gate_app
 SET active=false, invalidated_at=clock_timestamp(),
     invalidation_reason=TG_TABLE_SCHEMA||'.'||TG_TABLE_NAME||':'||TG_OP
 WHERE singleton AND active;
 RETURN NULL;
END $invalidate$;
ALTER FUNCTION cti.v2_mitre_invalidate_app() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_mitre_invalidate_app() FROM PUBLIC;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.data_sources
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.data_sources ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.raw_documents
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.raw_documents ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.object_sources
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.object_sources ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_ingestion_items
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.stix_ingestion_items ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_object_versions
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.stix_object_versions ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_version_conflicts
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.stix_version_conflicts ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.marking_share_rules
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.marking_share_rules ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;

CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.object_markings FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.object_markings ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.object_access_policies FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.object_access_policies ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_object_restrictions FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.v2_object_restrictions ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.organizations FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.organizations ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_common_intel_approvals FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_app();
ALTER TABLE cti.v2_common_intel_approvals ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app;
DO $patch$
DECLARE old_def text; new_def text;
 needle text := 'IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN';
BEGIN
 SELECT definition INTO STRICT old_def FROM pg_temp.pilot_function_before WHERE proname='v2_can_read_version';
 IF (length(old_def)-length(replace(old_def,needle,''))) <> length(needle) THEN RAISE EXCEPTION 'Unexpected read branch'; END IF;
 new_def := replace(old_def,needle,$branch$
 IF v_scope IS TRUE AND v_cross IS FALSE AND v_org=1 AND v_owner=1
    AND cti.current_tenant_org()=1
    AND current_setting('transaction_isolation')='read committed'
    AND EXISTS (SELECT 1 FROM cti.v2_mitre_review_gate_app g
      WHERE g.singleton AND g.active AND g.reviewed_at<=statement_timestamp()
        AND g.valid_until>statement_timestamp())
    AND v_visibility='private' AND v_restricted IS NOT TRUE
    AND (v_embargo IS NULL OR v_embargo<=statement_timestamp())
    AND EXISTS (
      SELECT 1 FROM cti.v2_mitre_local_read_app a
      JOIN cti.stix_object_versions v ON v.version_id=a.version_id
      JOIN cti.object_access_policies p ON p.version_id=a.version_id
      WHERE a.version_id=p_version AND p.redistribution_allowed IS FALSE
      AND a.payload_sha256=encode(sha256(convert_to(v.payload::text,'UTF8')),'hex')
      AND v.payload->'object_marking_refs'='["marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"]'::jsonb
      AND (NOT(v.payload?'granular_markings') OR v.payload->'granular_markings'='[]'::jsonb)
    ) THEN RETURN TRUE; END IF;
 IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN$branch$);
 EXECUTE new_def;
END $patch$;
DO $test$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_temp.pilot_function_before b JOIN pg_proc p ON p.oid=b.oid
 WHERE p.proowner IS DISTINCT FROM b.proowner OR p.proacl IS DISTINCT FROM b.proacl OR p.prosecdef IS DISTINCT FROM b.prosecdef OR p.proconfig IS DISTINCT FROM b.proconfig OR p.provolatile IS DISTINCT FROM b.provolatile
 OR (b.proname<>'v2_can_read_version' AND pg_get_functiondef(p.oid) IS DISTINCT FROM b.definition)) THEN RAISE EXCEPTION 'P05 function metadata or protected function changed'; END IF;
END $test$;
