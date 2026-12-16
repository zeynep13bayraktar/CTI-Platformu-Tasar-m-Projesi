\set ON_ERROR_STOP on
\pset pager off
\echo '4.3.F - MITRE IAM AND MARKING REGRESSION - ROLLBACK ONLY'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '10min';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
    OR session_user <> 'postgres' OR current_user <> 'postgres'
    OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
   RAISE EXCEPTION 'Wrong database, port, role or server address';
 END IF;
 IF to_regclass('cti.v2_mitre_local_read_pilot') IS NOT NULL
    OR to_regclass('cti.v2_mitre_review_gate_pilot') IS NOT NULL
    OR to_regprocedure('cti.v2_mitre_invalidate_pilot()') IS NOT NULL THEN
   RAISE EXCEPTION 'Unexpected existing pilot table';
 END IF;
 IF (SELECT md5(regexp_replace(btrim(prosrc, E' \n\r\t'), '[[:space:]]+', ' ', 'g'))
     FROM pg_proc WHERE oid='cti.v2_can_read_version(bigint)'::regprocedure) IS DISTINCT FROM '5915eecd2e5bee611cf0c33dfd6b75f1' THEN
   RAISE EXCEPTION 'Live read function changed; inspect before applying';
 END IF;
 IF (SELECT count(*) FROM pg_class WHERE oid IN ('cti.stix_object_versions'::regclass,'cti.object_access_policies'::regclass,'cti.marking_share_rules'::regclass,'cti.v2_marking_clearances'::regclass) AND relrowsecurity AND relforcerowsecurity) <> 4 THEN
   RAISE EXCEPTION 'Expected RLS/FORCE RLS missing';
 END IF;
 IF EXISTS (SELECT 1 FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') THEN
   RAISE EXCEPTION 'Marking rule already exists; inspect';
 END IF;
END $guard$;
-- Statement triggers on parents do not cover writes addressed directly to children.
-- Stop rather than assume the live layout matches the schema dump.
DO $layout$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_class c WHERE c.oid IN (
 'cti.data_sources'::regclass,'cti.raw_documents'::regclass,'cti.object_sources'::regclass,
 'cti.stix_ingestion_items'::regclass,'cti.stix_object_versions'::regclass,
 'cti.stix_version_conflicts'::regclass,'cti.marking_share_rules'::regclass)
 AND (c.relkind<>'r' OR EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid))) THEN
 RAISE EXCEPTION 'Partition/inheritance layout needs separate trigger coverage'; END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('cti_mitre_f_local','cti_mitre_f_foreign')) THEN
 RAISE EXCEPTION 'Fixture role already exists'; END IF;
 IF EXISTS(SELECT 1 FROM cti.organizations WHERE id=900000000043)
 OR EXISTS(SELECT 1 FROM cti.users WHERE id IN (900000000043,900000000044)) THEN
 RAISE EXCEPTION 'Fixture identity already exists'; END IF;
END $layout$;
\echo 'F00 layout and fixture guard PASS'
-- Freeze provenance and policy writes for the short, isolated test transaction.
LOCK TABLE cti.stix_object_versions, cti.object_sources, cti.raw_documents,
 cti.stix_ingestion_items, cti.data_sources, cti.stix_version_conflicts,
 cti.object_access_policies, cti.v2_object_restrictions, cti.marking_share_rules,
 cti.v2_marking_clearances IN SHARE MODE;
CREATE TEMP TABLE pilot_function_before ON COMMIT DROP AS
 SELECT oid, proname, proowner, proacl, prosecdef, proconfig, provolatile,
        pg_get_functiondef(oid) AS definition
 FROM pg_proc WHERE oid IN (
  'cti.v2_can_read_version(bigint)'::regprocedure,
  'cti.v2_marking_allowed(bigint,bigint,bigint,boolean)'::regprocedure,
  'cti.v2_platform_common_review(bigint)'::regprocedure,
  'cti.v2_grant_marking_clearance(bigint,bigint,text,timestamp with time zone,text,uuid)'::regprocedure,
  'cti.v2_taxii_release_eligible(uuid,bigint,bigint,bigint)'::regprocedure);
\echo 'P01 baseline as actual SESSION_USER'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $test$
BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'P01 identity/RLS failed'; END IF;
 IF (SELECT count(*) FROM cti.stix_object_versions) <> 1 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=26705) THEN RAISE EXCEPTION 'P01 baseline changed'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'P01 PASS'
\echo 'P02 source and exact marking preflight'
CREATE TEMP TABLE pilot_source ON COMMIT DROP AS
 SELECT ds.id FROM cti.data_sources ds
 JOIN (VALUES
 (1, 'MITRE ATT&CK TAXII', 'taxii', 'https://attack-taxii.mitre.org/api/v21/'),
(2, 'MITRE ATT&CK enterprise-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json'),
(3, 'MITRE ATT&CK mobile-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/mobile-attack/mobile-attack-20.1.json'),
(4, 'MITRE ATT&CK ics-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/ics-attack/ics-attack-20.1.json')
 ) AS e(id,name,source_type,base_url) ON ds.id=e.id AND ds.name=e.name AND ds.source_type=e.source_type AND ds.base_url=e.base_url
 WHERE ds.owner_organization_id=1 AND ds.redistribution_allowed IS FALSE AND nullif(btrim(ds.license_info),'') IS NOT NULL;
DO $test$
BEGIN
 IF (SELECT count(*) FROM pg_temp.pilot_source) <> 4 THEN RAISE EXCEPTION 'P02 source metadata mismatch'; END IF;
 IF (SELECT count(*) FROM cti.stix_object_versions WHERE stix_id='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') <> 1 OR NOT EXISTS (
   SELECT 1 FROM cti.stix_object_versions WHERE version_id=26705 AND payload =
   '{"id":"marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168","type":"marking-definition","created":"2017-06-01T00:00:00.000Z","definition":{"statement":"Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."},"spec_version":"2.1","created_by_ref":"identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5","definition_type":"statement"}'::jsonb
 ) THEN RAISE EXCEPTION 'P02 marking definition mismatch'; END IF;
END $test$;
\echo 'P02 PASS'
CREATE TEMP TABLE pilot_target ON COMMIT DROP AS
 SELECT v.version_id, v.payload FROM cti.stix_object_versions v
 WHERE v.payload->'object_marking_refs' ? 'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168';
ALTER TABLE pg_temp.pilot_target ADD PRIMARY KEY(version_id);
CREATE TEMP TABLE pilot_links ON COMMIT DROP AS
 SELECT os.id,os.version_id,os.document_id,os.extraction_method
 FROM cti.object_sources os JOIN pg_temp.pilot_target t ON t.version_id=os.version_id;
CREATE INDEX ON pg_temp.pilot_links(version_id);
CREATE INDEX ON pg_temp.pilot_links(document_id);
\echo 'P03 raw document hash and JSON equality (once per document)'
CREATE TEMP TABLE pilot_docs ON COMMIT DROP AS
 SELECT rd.id, rd.raw_payload,
   COALESCE(rd.content_hash=encode(sha256(convert_to(rd.raw_text,'UTF8')),'hex')
   AND CASE WHEN rd.raw_text IS JSON OBJECT THEN rd.raw_text::jsonb=rd.raw_payload ELSE false END
   AND jsonb_typeof(rd.raw_payload->'objects')='array',false) AS valid
 FROM cti.raw_documents rd JOIN pg_temp.pilot_source s ON s.id=rd.source_id
 JOIN (SELECT DISTINCT document_id FROM pg_temp.pilot_links) l ON l.document_id=rd.id;
SELECT count(*) AS source_documents, count(*) FILTER (WHERE NOT valid) AS invalid_documents FROM pg_temp.pilot_docs;
DO $test$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_temp.pilot_docs WHERE NOT valid) THEN RAISE EXCEPTION 'P03 raw evidence invalid'; END IF;
END $test$;
\echo 'P03 PASS'
-- Expand each raw document only once; item_index in the ingestion table is zero-based.
CREATE TEMP TABLE pilot_raw_items ON COMMIT DROP AS
 SELECT d.id AS document_id, (a.ordinality-1)::integer AS item_index, a.value AS payload
 FROM pg_temp.pilot_docs d CROSS JOIN LATERAL jsonb_array_elements(
 CASE WHEN d.valid THEN d.raw_payload->'objects' ELSE '[]'::jsonb END
 ) WITH ORDINALITY AS a(value,ordinality);
ALTER TABLE pg_temp.pilot_raw_items ADD PRIMARY KEY(document_id,item_index);
ANALYZE pg_temp.pilot_raw_items;
ANALYZE pg_temp.pilot_links;
ANALYZE pg_temp.pilot_target;
\echo 'P04 full provenance and private policy preflight'
CREATE TEMP TABLE pilot_verified_links ON COMMIT DROP AS
 SELECT DISTINCT l.id FROM pg_temp.pilot_links l
 JOIN pg_temp.pilot_target t ON t.version_id=l.version_id
 JOIN cti.stix_ingestion_items i ON i.document_id=l.document_id AND i.imported_version_id=l.version_id
 JOIN pg_temp.pilot_raw_items a ON a.document_id=i.document_id AND a.item_index=i.item_index
 WHERE l.extraction_method='validated_stix_import' AND i.status IN ('imported','duplicate')
 AND i.validated_at IS NOT NULL AND i.candidate_payload=t.payload AND a.payload=t.payload;
ALTER TABLE pg_temp.pilot_verified_links ADD PRIMARY KEY(id);
CREATE TABLE cti.v2_mitre_local_read_pilot (
 version_id bigint PRIMARY KEY, payload_sha256 text NOT NULL
);
ALTER TABLE cti.v2_mitre_local_read_pilot ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_mitre_local_read_pilot FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_mitre_local_read_pilot FROM PUBLIC;
GRANT SELECT ON cti.v2_mitre_local_read_pilot TO cti_security_function_owner;
CREATE POLICY pilot_definer_read ON cti.v2_mitre_local_read_pilot FOR SELECT TO cti_security_function_owner USING (true);
INSERT INTO cti.v2_mitre_local_read_pilot(version_id,payload_sha256)
 SELECT t.version_id, encode(sha256(convert_to(t.payload::text,'UTF8')),'hex')
 FROM pg_temp.pilot_target t JOIN cti.object_access_policies p ON p.version_id=t.version_id
 WHERE p.owner_organization_id=1 AND p.visibility='private' AND p.redistribution_allowed IS FALSE
 AND (p.embargo_until IS NULL OR p.embargo_until<=statement_timestamp())
 AND t.payload->'object_marking_refs' = '["marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"]'::jsonb
 AND (NOT(t.payload?'granular_markings') OR t.payload->'granular_markings'='[]'::jsonb)
 AND NOT EXISTS(SELECT 1 FROM cti.v2_object_restrictions r WHERE r.version_id=t.version_id AND r.enabled)
 AND NOT EXISTS(SELECT 1 FROM cti.stix_version_conflicts f WHERE f.existing_version_id=t.version_id AND f.status IN ('open','reviewing'))
 AND EXISTS(SELECT 1 FROM pg_temp.pilot_links l WHERE l.version_id=t.version_id)
 AND NOT EXISTS(SELECT 1 FROM pg_temp.pilot_links l LEFT JOIN pg_temp.pilot_verified_links k ON k.id=l.id WHERE l.version_id=t.version_id AND k.id IS NULL);
SELECT (SELECT count(*) FROM pg_temp.pilot_target) AS marked_versions,
 (SELECT count(*) FROM pg_temp.pilot_links) AS source_links,
 (SELECT count(*) FROM pg_temp.pilot_verified_links) AS verified_links,
 (SELECT count(*) FROM cti.v2_mitre_local_read_pilot) AS eligible_versions;
DO $test$ BEGIN
 IF (SELECT count(*) FROM pg_temp.pilot_target) <> 31795 OR (SELECT count(*) FROM cti.v2_mitre_local_read_pilot) <> 31795 THEN
   RAISE EXCEPTION 'P04 not all expected versions passed; inspect, do not loosen conditions';
 END IF;
END $test$;
\echo 'P04 PASS'
-- The entire reviewed batch is invalidated by evidence mutations. This is deliberately
-- conservative and is not a design for continuous production ingestion.
CREATE TABLE cti.v2_mitre_review_gate_pilot (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 active boolean NOT NULL,
 reviewed_at timestamptz NOT NULL,
 valid_until timestamptz NOT NULL CHECK (valid_until > reviewed_at),
 invalidated_at timestamptz,
 invalidation_reason text,
 CHECK ((active AND invalidated_at IS NULL AND invalidation_reason IS NULL)
     OR (NOT active AND invalidated_at IS NOT NULL AND invalidation_reason IS NOT NULL))
);
ALTER TABLE cti.v2_mitre_review_gate_pilot ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_mitre_review_gate_pilot FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_mitre_review_gate_pilot FROM PUBLIC;
GRANT SELECT ON cti.v2_mitre_review_gate_pilot TO cti_security_function_owner;
GRANT UPDATE(active,invalidated_at,invalidation_reason) ON cti.v2_mitre_review_gate_pilot TO cti_security_function_owner;
CREATE POLICY mitre_gate_select_pilot ON cti.v2_mitre_review_gate_pilot
 FOR SELECT TO cti_security_function_owner USING (true);
CREATE POLICY mitre_gate_invalidate_pilot ON cti.v2_mitre_review_gate_pilot
 FOR UPDATE TO cti_security_function_owner USING (active) WITH CHECK (NOT active);
INSERT INTO cti.v2_mitre_review_gate_pilot(singleton,active,reviewed_at,valid_until)
 VALUES(true,true,statement_timestamp(),statement_timestamp()+interval '24 hours');
CREATE FUNCTION cti.v2_mitre_invalidate_pilot() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path TO pg_catalog, cti, pg_temp AS $invalidate$
BEGIN
 UPDATE cti.v2_mitre_review_gate_pilot
 SET active=false, invalidated_at=clock_timestamp(),
     invalidation_reason=TG_TABLE_SCHEMA||'.'||TG_TABLE_NAME||':'||TG_OP
 WHERE singleton AND active;
 RETURN NULL;
END $invalidate$;
ALTER FUNCTION cti.v2_mitre_invalidate_pilot() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_mitre_invalidate_pilot() FROM PUBLIC;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.data_sources
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.data_sources ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.raw_documents
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.raw_documents ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.object_sources
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.object_sources ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_ingestion_items
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.stix_ingestion_items ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_object_versions
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.stix_object_versions ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.stix_version_conflicts
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.stix_version_conflicts ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;
CREATE TRIGGER v2_mitre_invalidate_pilot BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.marking_share_rules
 FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_mitre_invalidate_pilot();
ALTER TABLE cti.marking_share_rules ENABLE ALWAYS TRIGGER v2_mitre_invalidate_pilot;

\echo 'P05 patch only the read function, preserving its existing branches'
DO $patch$
DECLARE old_def text; new_def text;
 needle text := 'IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN';
BEGIN
 SELECT definition INTO STRICT old_def FROM pg_temp.pilot_function_before WHERE proname='v2_can_read_version';
 IF (length(old_def)-length(replace(old_def,needle,''))) <> length(needle) THEN RAISE EXCEPTION 'Unexpected read branch'; END IF;
 new_def := replace(old_def,needle,$branch$
 IF v_scope IS TRUE AND v_cross IS FALSE AND v_org=1 AND v_owner=1
    AND current_setting('transaction_isolation')='read committed'
    AND EXISTS (SELECT 1 FROM cti.v2_mitre_review_gate_pilot g
      WHERE g.singleton AND g.active AND g.reviewed_at<=statement_timestamp()
        AND g.valid_until>statement_timestamp())
    AND v_visibility='private' AND v_restricted IS NOT TRUE
    AND (v_embargo IS NULL OR v_embargo<=statement_timestamp())
    AND EXISTS (
      SELECT 1 FROM cti.v2_mitre_local_read_pilot a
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
\echo 'P05 PASS'
\echo 'P06 viewer positive/negative RLS and listing tests'
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT session_user, current_user, cti.v2_actor_id() AS actor, row_security_active('cti.stix_object_versions'::regclass) AS rls_active;
SELECT count(*) AS visible_versions, count(*) FILTER (WHERE version_id IN (4,5,6)) AS restricted_visible FROM cti.stix_object_versions;
SELECT count(*) AS list_function_first_100 FROM cti.list_tenant_stix_versions(false,100);
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass) OR has_table_privilege(current_user,'cti.v2_mitre_local_read_pilot','SELECT') THEN RAISE EXCEPTION 'P06 identity/RLS/manifest ACL failed'; END IF;
 IF (SELECT count(*) FROM cti.stix_object_versions) <> 31796 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (4,5,6)) OR (SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)) <> 100 THEN RAISE EXCEPTION 'P06 visibility or listing mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'P06 PASS'
\echo 'P07 sample without review and with mismatched review hash must be denied'
SELECT min(version_id) AS sample_id FROM cti.v2_mitre_local_read_pilot \gset
SELECT cti.v2_marking_allowed(:sample_id,1,1,false) AS general_local_marking,
 cti.v2_marking_allowed(:sample_id,1,1,true) AS general_cross_marking;
-- Assert the general marking path is still closed for this example.
DO $test$ DECLARE v bigint; BEGIN
 SELECT min(version_id) INTO v FROM cti.v2_mitre_local_read_pilot;
 IF cti.v2_marking_allowed(v,1,1,false) IS DISTINCT FROM false OR cti.v2_marking_allowed(v,1,1,true) IS DISTINCT FROM false THEN RAISE EXCEPTION 'P07 general marking path unexpectedly open'; END IF;
END $test$;
UPDATE cti.v2_mitre_local_read_pilot SET payload_sha256=repeat('0',64) WHERE version_id=:sample_id;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:sample_id) AS hash_mismatch_denied \gset
\if :hash_mismatch_denied
\echo 'P07 hash mismatch PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
DELETE FROM cti.v2_mitre_local_read_pilot WHERE version_id=:sample_id;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:sample_id) AS no_review_denied \gset
\if :no_review_denied
\echo 'P07 missing review PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
\echo 'P07 PASS'

\echo 'L01 gate and trigger ACLs'
DO $test$
BEGIN
 IF (SELECT count(*) FROM pg_trigger WHERE tgname='v2_mitre_invalidate_pilot'
   AND tgfoid='cti.v2_mitre_invalidate_pilot()'::regprocedure AND tgenabled='A' AND NOT tgisinternal) <> 7 THEN
   RAISE EXCEPTION 'L01 trigger count/state mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_class WHERE oid='cti.v2_mitre_review_gate_pilot'::regclass AND relrowsecurity AND relforcerowsecurity) THEN
   RAISE EXCEPTION 'L01 gate RLS missing'; END IF;
 IF has_table_privilege('cti_api_demo_login','cti.v2_mitre_review_gate_pilot','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
    OR has_any_column_privilege('cti_api_demo_login','cti.v2_mitre_review_gate_pilot','SELECT,INSERT,UPDATE')
    OR has_function_privilege('cti_api_demo_login','cti.v2_mitre_invalidate_pilot()','EXECUTE') THEN
   RAISE EXCEPTION 'L01 viewer can access review controls'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid='cti.v2_mitre_invalidate_pilot()'::regprocedure
   AND p.prosecdef AND pg_get_userbyid(p.proowner)='cti_security_function_owner'
   AND p.proconfig=ARRAY['search_path=pg_catalog, cti, pg_temp']) THEN RAISE EXCEPTION 'L01 trigger function metadata mismatch'; END IF;
END $test$;
SELECT min(version_id) AS life_sample FROM cti.v2_mitre_local_read_pilot \gset
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_can_read_version(:life_sample) AS life_baseline \gset
\if :life_baseline
\echo 'L01 PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
\echo 'L02 actual source license change revokes batch'
SAVEPOINT life_license;
UPDATE cti.data_sources SET license_info=license_info||' [rollback lifecycle test]' WHERE id=2;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.data_sources:UPDATE') THEN RAISE EXCEPTION 'L02 gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L02 PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_license;
RELEASE SAVEPOINT life_license;
\echo 'L03 statement-level invalidation coverage (no-op updates)'
SAVEPOINT life_noop;
UPDATE cti.data_sources SET license_info=license_info WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.data_sources:UPDATE') THEN RAISE EXCEPTION 'L03 data_sources gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 data_sources PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.raw_documents SET content_hash=content_hash WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.raw_documents:UPDATE') THEN RAISE EXCEPTION 'L03 raw_documents gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 raw_documents PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.object_sources SET extraction_method=extraction_method WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.object_sources:UPDATE') THEN RAISE EXCEPTION 'L03 object_sources gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 object_sources PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.stix_ingestion_items SET candidate_payload=candidate_payload WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.stix_ingestion_items:UPDATE') THEN RAISE EXCEPTION 'L03 stix_ingestion_items gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 stix_ingestion_items PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.stix_object_versions SET payload=payload WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.stix_object_versions:UPDATE') THEN RAISE EXCEPTION 'L03 stix_object_versions gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 stix_object_versions PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.stix_version_conflicts SET status=status WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.stix_version_conflicts:UPDATE') THEN RAISE EXCEPTION 'L03 stix_version_conflicts gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 stix_version_conflicts PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
SAVEPOINT life_noop;
UPDATE cti.marking_share_rules SET notes=notes WHERE false;
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_pilot WHERE singleton AND NOT active AND invalidation_reason='cti.marking_share_rules:UPDATE') THEN RAISE EXCEPTION 'L03 marking_share_rules gate not revoked'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L03 marking_share_rules PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_noop;
RELEASE SAVEPOINT life_noop;
\echo 'L03 PASS'
\echo 'L04 expired review must deny read (simulated past expiry)'
SAVEPOINT life_expired;
UPDATE cti.v2_mitre_review_gate_pilot
 SET reviewed_at=statement_timestamp()-interval '2 days', valid_until=statement_timestamp()-interval '1 day';
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L04 PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_expired;
RELEASE SAVEPOINT life_expired;
\echo 'L05 explicit administrator revocation'
SAVEPOINT life_revoke;
UPDATE cti.v2_mitre_review_gate_pilot SET active=false,invalidated_at=clock_timestamp(),invalidation_reason='rollback test revocation' WHERE singleton;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS denied \gset
\if :denied
\echo 'L05 PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT life_revoke;
RELEASE SAVEPOINT life_revoke;
\echo 'L06 rolled-back evidence mutation restores approved state'
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_can_read_version(:life_sample) AS restored \gset
\if :restored
\echo 'L06 PASS'
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;


\echo 'F01 temporary identities: no permission and foreign Viewer'
-- Explicit identity values avoid advancing identity sequences. These roles cannot
-- connect over TCP (NOLOGIN); SESSION AUTHORIZATION exercises the real RLS actor path.
CREATE ROLE cti_mitre_f_local NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE cti_mitre_f_foreign NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT cti_tenant_reader TO cti_mitre_f_local, cti_mitre_f_foreign;
INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE
VALUES(900000000043,'MITRE rollback fixture organization',true,false);
INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES
(900000000043,1,'mitre-local-f@example.invalid','mitre-local-f-rollback',true),
(900000000044,900000000043,'mitre-foreign-f@example.invalid','mitre-foreign-f-rollback',true);
INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES
(900000000043,1,true),(900000000044,900000000043,true);
INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid)
SELECT rolname, CASE rolname WHEN 'cti_mitre_f_local' THEN 900000000043 ELSE 900000000044 END,true,oid
FROM pg_roles WHERE rolname IN ('cti_mitre_f_local','cti_mitre_f_foreign');
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
SELECT 900000000044,900000000043,id FROM cti.roles WHERE name='CTI v2 Viewer';
DO $test$ BEGIN
 IF cti.v2_has_permission(900000000043,1,'stix.object.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000044,900000000043,'stix.object.read') IS DISTINCT FROM true THEN
 RAISE EXCEPTION 'F01 fixture permission mismatch'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_mitre_f_local;
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000043::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions) THEN RAISE EXCEPTION 'F01 no-permission user visible data or wrong identity'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_mitre_f_foreign;
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000044::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions) THEN RAISE EXCEPTION 'F01 foreign Viewer visible data or wrong identity'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'F01 PASS'
\echo 'F02 same-org Viewer positive, membership disabled and expired negative'
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
SELECT 900000000043,1,id FROM cti.roles WHERE name='CTI v2 Viewer';
SET SESSION AUTHORIZATION cti_mitre_f_local;
SELECT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
SAVEPOINT f_membership;
UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=900000000043 AND organization_id=1;
SET SESSION AUTHORIZATION cti_mitre_f_local;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_membership;
UPDATE cti.v2_org_memberships SET expires_at=statement_timestamp()-interval '1 day' WHERE user_id=900000000043 AND organization_id=1;
SET SESSION AUTHORIZATION cti_mitre_f_local;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_membership;
RELEASE SAVEPOINT f_membership;
\echo 'F02 PASS'
\echo 'F03 current policy and restriction checks'
SAVEPOINT f_policy;
UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=:life_sample;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_policy;
UPDATE cti.object_access_policies SET embargo_until=statement_timestamp()+interval '1 day' WHERE version_id=:life_sample;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_policy;
INSERT INTO cti.v2_object_restrictions(version_id,enabled,changed_by) VALUES(:life_sample,true,1)
ON CONFLICT(version_id) DO UPDATE SET enabled=true,changed_by=1;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_policy;
RELEASE SAVEPOINT f_policy;
\echo 'F03 PASS'
\echo 'F04 foreign grant does not open MITRE marking exception'
SAVEPOINT f_grant;
UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=:life_sample;
INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read,can_redistribute,granted_by_user_id)
VALUES(:life_sample,900000000043,true,false,1);
SET SESSION AUTHORIZATION cti_mitre_f_foreign;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_grant;
RELEASE SAVEPOINT f_grant;
\echo 'F04 PASS'
\echo 'F05 synthetic marking regression on one sample, each change rolled back'
-- The evidence mutation also closes the MITRE gate. These are synthetic payloads,
-- not imported or published intelligence. The old marking function is unchanged.
SAVEPOINT f_marking;
UPDATE cti.stix_object_versions SET payload=jsonb_set(payload,'{object_marking_refs}',
 '["marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"]'::jsonb) WHERE version_id=:life_sample;
SELECT cti.v2_marking_allowed(:life_sample,1,1,false) AND NOT cti.v2_marking_allowed(:life_sample,1,1,true) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_marking;
UPDATE cti.stix_object_versions SET payload=jsonb_set(payload,'{object_marking_refs}',
 '["marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421"]'::jsonb) WHERE version_id=:life_sample;
SELECT NOT cti.v2_marking_allowed(:life_sample,1,1,false) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref,expires_at)
VALUES(1,1,'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421',statement_timestamp()+interval '1 hour');
SELECT cti.v2_marking_allowed(:life_sample,1,1,false) AND NOT cti.v2_marking_allowed(:life_sample,1,1,true) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_marking;
UPDATE cti.stix_object_versions SET payload=jsonb_set(payload,'{object_marking_refs}',
 '["marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"]'::jsonb) WHERE version_id=:life_sample;
SELECT NOT cti.v2_marking_allowed(:life_sample,1,1,false) AND NOT cti.v2_marking_allowed(:life_sample,1,1,true) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
ROLLBACK TO SAVEPOINT f_marking;
UPDATE cti.stix_object_versions SET payload=jsonb_set(payload,'{object_marking_refs}',
 '["marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168","marking-definition--00000000-0000-4000-8000-000000000043"]'::jsonb) WHERE version_id=:life_sample;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT NOT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT f_marking;
RELEASE SAVEPOINT f_marking;
\echo 'F05 PASS'
\echo 'F06 original sample still visible and protected functions unchanged'
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_can_read_version(:life_sample) AS ok \gset
\if :ok
\else
SELECT 1/0;
\endif
RESET SESSION AUTHORIZATION;
DO $test$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_temp.pilot_function_before b JOIN pg_proc p ON p.oid=b.oid
 WHERE p.proowner IS DISTINCT FROM b.proowner OR p.proacl IS DISTINCT FROM b.proacl OR p.prosecdef IS DISTINCT FROM b.prosecdef OR p.proconfig IS DISTINCT FROM b.proconfig
 OR (b.proname<>'v2_can_read_version' AND pg_get_functiondef(p.oid) IS DISTINCT FROM b.definition)) THEN RAISE EXCEPTION 'F06 metadata or protected function changed'; END IF;
END $test$;
\echo 'F06 PASS'

ROLLBACK;
\echo 'P08 verify original state after rollback'
DO $test$ BEGIN
 IF to_regclass('cti.v2_mitre_local_read_pilot') IS NOT NULL OR
 to_regclass('cti.v2_mitre_review_gate_pilot') IS NOT NULL OR
 to_regprocedure('cti.v2_mitre_invalidate_pilot()') IS NOT NULL OR
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgname='v2_mitre_invalidate_pilot') OR
 (SELECT md5(regexp_replace(btrim(prosrc,E' \n\r\t'),'[[:space:]]+',' ','g')) FROM pg_proc WHERE oid='cti.v2_can_read_version(bigint)'::regprocedure) IS DISTINCT FROM '5915eecd2e5bee611cf0c33dfd6b75f1' THEN RAISE EXCEPTION 'P08 rollback verification failed'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT count(*) AS visible_versions_after_rollback FROM cti.stix_object_versions;
DO $test$ BEGIN
 IF (SELECT count(*) FROM cti.stix_object_versions) <> 1 THEN RAISE EXCEPTION 'P08 baseline not restored'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'P08 PASS - ROLLBACK COMPLETE - NO PERSISTENT CHANGES'

DO $test$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('cti_mitre_f_local','cti_mitre_f_foreign')) OR
 EXISTS(SELECT 1 FROM cti.users WHERE id IN (900000000043,900000000044)) OR
 EXISTS(SELECT 1 FROM cti.organizations WHERE id=900000000043) THEN RAISE EXCEPTION 'F07 fixture cleanup failed'; END IF;
END $test$;
\echo 'F07 PASS - temporary identities removed'
\echo '4.3.F IAM AND MARKING REGRESSION COMPLETE - NO PERSISTENT CHANGES' 
