\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 9 - PIPELINE AUTHORIZATION PROOF - ROLLBACK ONLY'
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL lock_timeout='3s';
SET LOCAL statement_timeout='30s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432'
 OR session_user<>'postgres' OR current_user<>'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 THEN RAISE EXCEPTION 'Wrong test environment'; END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_pipeline_proof_owner_dev')
 OR to_regclass('cti.pipeline_read_grants_proof_dev') IS NOT NULL
 OR to_regprocedure('cti.pipeline_summary_proof_dev()') IS NOT NULL
 OR to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL
 THEN RAISE EXCEPTION 'Missing dependency or proof objects already present'; END IF;
 IF (SELECT count(*) FROM cti.stix_ingestion_items WHERE status='imported')<>31796
 OR (SELECT count(*) FROM cti.stix_ingestion_items WHERE status='duplicate')<>304
 OR (SELECT count(*) FROM cti.stix_ingestion_items)<>32100
 OR (SELECT count(*) FROM cti.v2_ingest_service_events)<>401
 OR (SELECT count(*) FROM cti.stix_version_conflicts)<>0
 OR (SELECT count(*) FROM cti.v2_ingest_work_leases)<>0
 OR (SELECT count(*) FROM cti.data_sources)<>6
 OR EXISTS(SELECT 1 FROM cti.data_sources WHERE owner_organization_id IS DISTINCT FROM 1)
 THEN RAISE EXCEPTION 'Baseline changed; inspect before continuing'; END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='cti' AND c.relname IN ('data_sources','raw_documents','stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases','object_access_policies')
 AND NOT (c.relrowsecurity AND c.relforcerowsecurity)) THEN RAISE EXCEPTION 'RLS baseline changed'; END IF;
 IF EXISTS(SELECT 1 FROM cti.data_sources WHERE id IN (900000000491,900000000492))
 OR EXISTS(SELECT 1 FROM cti.raw_documents WHERE id IN (900000000491,900000000492))
 OR EXISTS(SELECT 1 FROM cti.stix_ingestion_items WHERE id IN (900000000491,900000000492))
 OR EXISTS(SELECT 1 FROM cti.stix_version_conflicts WHERE id IN (900000000491,900000000492))
 THEN RAISE EXCEPTION 'Proof fixture ID collision'; END IF;
END $guard$;
SELECT md5(jsonb_build_array(
 (SELECT count(*) FROM cti.data_sources), (SELECT count(*) FROM cti.raw_documents),
 (SELECT count(*) FROM cti.stix_ingestion_items), (SELECT count(*) FROM cti.stix_version_conflicts),
 (SELECT count(*) FROM cti.v2_ingest_service_events), (SELECT count(*) FROM cti.v2_ingest_work_leases),
 (SELECT jsonb_agg(to_jsonb(g)) FROM cti.v2_mitre_review_gate_dev g),
 (SELECT count(*) FROM cti.v2_mitre_review_events_dev),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id,organization_id) FROM cti.v2_org_memberships m),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id,organization_id,role_id) FROM cti.v2_org_user_roles r),
 (SELECT jsonb_agg(code ORDER BY code) FROM cti.permissions)
)::text) AS baseline \gset
\echo 'T90 PASS - test environment and baseline'
-- No persistent changes. This role is deliberately not a member of tenant/service roles.
CREATE ROLE cti_pipeline_proof_owner_dev NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_pipeline_proof_owner_dev;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev() TO cti_pipeline_proof_owner_dev;
CREATE TABLE cti.pipeline_read_grants_proof_dev (
 user_id bigint NOT NULL REFERENCES cti.users(id),
 organization_id bigint NOT NULL REFERENCES cti.organizations(id),
 db_role_oid oid NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(user_id,organization_id)
);
ALTER TABLE cti.pipeline_read_grants_proof_dev ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.pipeline_read_grants_proof_dev FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.pipeline_read_grants_proof_dev FROM PUBLIC;
CREATE POLICY pipeline_proof_grants ON cti.pipeline_read_grants_proof_dev FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT ON cti.pipeline_read_grants_proof_dev TO cti_pipeline_proof_owner_dev;
GRANT SELECT (id,owner_organization_id) ON cti.data_sources TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.data_sources FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (id,source_id) ON cti.raw_documents TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.raw_documents FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (id,document_id,status,conflict_id) ON cti.stix_ingestion_items TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.stix_ingestion_items FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (id,document_id,existing_version_id,status) ON cti.stix_version_conflicts TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.stix_version_conflicts FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (version_id,owner_organization_id) ON cti.object_access_policies TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.object_access_policies FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (stage,event,item_id,document_id) ON cti.v2_ingest_service_events TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.v2_ingest_service_events FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
GRANT SELECT (item_id,stage,expires_at) ON cti.v2_ingest_work_leases TO cti_pipeline_proof_owner_dev;
CREATE POLICY pipeline_proof_read ON cti.v2_ingest_work_leases FOR SELECT TO cti_pipeline_proof_owner_dev USING (true);
CREATE FUNCTION cti.pipeline_summary_proof_dev() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp'
SET row_security TO 'on'
AS $fn$
DECLARE a record; result jsonb;
BEGIN
 -- No caller-supplied user, organization, SQL or identifier.
 SELECT * INTO a FROM cti.v2_auth_self_access_dev();
 IF NOT FOUND OR NOT COALESCE('source.document.read'=ANY(a.effective_permissions),false) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.pipeline_read_grants_proof_dev g
  JOIN pg_catalog.pg_roles r ON r.oid=g.db_role_oid AND r.rolname=SESSION_USER
  WHERE g.user_id=a.user_id AND g.organization_id=a.organization_id
  AND g.expires_at>statement_timestamp()) THEN RETURN NULL; END IF;
 WITH docs AS MATERIALIZED (
  SELECT d.id FROM cti.raw_documents d JOIN cti.data_sources s ON s.id=d.source_id
  WHERE s.owner_organization_id=a.organization_id
 ), conflicts AS MATERIALIZED (
  SELECT c.id,c.document_id,c.status FROM cti.stix_version_conflicts c
  JOIN docs d ON d.id=c.document_id
  JOIN cti.object_access_policies p ON p.version_id=c.existing_version_id AND p.owner_organization_id=a.organization_id
 ), items AS MATERIALIZED (
  SELECT i.id,i.status FROM cti.stix_ingestion_items i JOIN docs d ON d.id=i.document_id
  WHERE i.status<>'conflict' OR EXISTS(SELECT 1 FROM conflicts c WHERE c.id=i.conflict_id AND c.document_id=i.document_id)
 ), events AS MATERIALIZED (
  SELECT e.stage,e.event FROM cti.v2_ingest_service_events e
  WHERE (e.document_id IS NOT NULL AND e.item_id IS NULL AND EXISTS(SELECT 1 FROM docs d WHERE d.id=e.document_id))
  OR (e.document_id IS NULL AND e.item_id IS NOT NULL AND EXISTS(SELECT 1 FROM items i WHERE i.id=e.item_id AND (e.event<>'conflict' OR i.status='conflict')))
 ), leases AS MATERIALIZED (
  SELECT l.stage,l.expires_at FROM cti.v2_ingest_work_leases l JOIN items i ON i.id=l.item_id
 )
 SELECT jsonb_build_object(
 'candidate_status',COALESCE((SELECT jsonb_object_agg(status,n) FROM (SELECT status,count(*) n FROM items GROUP BY status) x),'{}'::jsonb),
 'conflict_status',COALESCE((SELECT jsonb_object_agg(status,n) FROM (SELECT status,count(*) n FROM conflicts GROUP BY status) x),'{}'::jsonb),
 'service_events',COALESCE((SELECT jsonb_object_agg(stage||':'||event,n) FROM (SELECT stage,event,count(*) n FROM events GROUP BY stage,event) x),'{}'::jsonb),
 'leases',jsonb_build_object('active',(SELECT count(*) FROM leases WHERE expires_at>statement_timestamp()),'expired',(SELECT count(*) FROM leases WHERE expires_at<=statement_timestamp()))
 ) INTO result;
 RETURN result;
END $fn$;
ALTER FUNCTION cti.pipeline_summary_proof_dev() OWNER TO cti_pipeline_proof_owner_dev;
REVOKE ALL ON FUNCTION cti.pipeline_summary_proof_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.pipeline_summary_proof_dev() TO cti_api_demo_login,cti_api_analyst_dev,cti_api_foreign_dev;
-- Owner has only selected metadata columns; check forbidden sensitive columns.
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_pipeline_proof_owner_dev' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
 OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_pipeline_proof_owner_dev'::regrole OR member='cti_pipeline_proof_owner_dev'::regrole)
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.stix_ingestion_items','candidate_payload','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.stix_ingestion_items','validation_issues','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.raw_documents','raw_payload','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.raw_documents','raw_text','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.stix_version_conflicts','incoming_payload','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.v2_ingest_service_events','actor','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.v2_ingest_work_leases','token','SELECT')
 OR has_column_privilege('cti_pipeline_proof_owner_dev','cti.data_sources','config','SELECT')
 OR EXISTS(SELECT 1 FROM (VALUES ('data_sources'),('raw_documents'),('stix_ingestion_items'),('stix_version_conflicts'),('object_access_policies'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_proof_dev')) t(n)
 WHERE has_table_privilege('cti_pipeline_proof_owner_dev','cti.'||t.n,'INSERT,UPDATE,DELETE,TRUNCATE')
 OR has_any_column_privilege('cti_pipeline_proof_owner_dev','cti.'||t.n,'INSERT,UPDATE'))
 THEN RAISE EXCEPTION 'Unsafe owner'; END IF;
 IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unbound admin returned summary'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_proof_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_proof_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_proof_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T91 PASS - all three denied without grant; no direct table access; minimal owner'
-- Explicit test grants only. Source permission is a separate necessary condition.
INSERT INTO cti.pipeline_read_grants_proof_dev SELECT 900000000441,1,oid,statement_timestamp()+interval '1 hour' FROM pg_roles WHERE rolname='cti_api_analyst_dev';
INSERT INTO cti.pipeline_read_grants_proof_dev SELECT 1,1,oid,statement_timestamp()+interval '1 hour' FROM pg_roles WHERE rolname='cti_api_demo_login';
INSERT INTO cti.pipeline_read_grants_proof_dev SELECT 900000000442,900000000441,oid,statement_timestamp()+interval '1 hour' FROM pg_roles WHERE rolname='cti_api_foreign_dev';
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_proof_dev(); BEGIN
 IF j IS DISTINCT FROM '{"candidate_status":{"imported":31796,"duplicate":304},"conflict_status":{},"service_events":{"collect:queued":1,"import:claimed":100,"import:duplicate":100,"validate:claimed":100,"validate:validated":100},"leases":{"active":0,"expired":0}}'::jsonb THEN RAISE EXCEPTION 'Summary differs from Q91-Q94 baseline'; END IF;
END $t$;
SELECT cti.pipeline_summary_proof_dev() AS authorized_summary;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Demo without source permission got summary'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign without source permission got summary'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T92 PASS - exact authorized aggregate; grant alone insufficient'
-- Explicit high IDs avoid advancing identity sequences. Source ownership and missing lineage tests.
INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type) OVERRIDING SYSTEM VALUE VALUES
 (900000000491,900000000441,'pipeline-proof-foreign','proof'),(900000000492,NULL,'pipeline-proof-unowned','proof');
INSERT INTO cti.raw_documents(id,source_id,raw_text) OVERRIDING SYSTEM VALUE VALUES
 (900000000491,900000000491,'synthetic proof only'),(900000000492,900000000492,'synthetic proof only');
INSERT INTO cti.stix_ingestion_items(id,document_id,item_index,candidate_payload) OVERRIDING SYSTEM VALUE VALUES
 (900000000491,900000000491,0,'{}'),(900000000492,900000000492,0,'{}');
INSERT INTO cti.v2_ingest_service_events(stage,event,document_id) VALUES ('collect','queued',900000000491),('collect','queued',900000000492);
INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at) VALUES
 (900000000491,'validate',gen_random_uuid(),statement_timestamp()+interval '1 hour'),
 (900000000492,'validate',gen_random_uuid(),statement_timestamp()-interval '1 hour');
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_proof_dev(); BEGIN
 IF j IS DISTINCT FROM '{"candidate_status":{"imported":31796,"duplicate":304},"conflict_status":{},"service_events":{"collect:queued":1,"import:claimed":100,"import:duplicate":100,"validate:claimed":100,"validate:validated":100},"leases":{"active":0,"expired":0}}'::jsonb THEN RAISE EXCEPTION 'Foreign or unowned records leaked'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T93 PASS - foreign and unowned candidates/events/leases excluded'
-- Positive conflict and lease fixture (same-org source and version policy); missing-policy conflict excluded.
INSERT INTO cti.stix_version_conflicts(id,existing_version_id,stix_id,incoming_payload,document_id) OVERRIDING SYSTEM VALUE
 SELECT 900000000491,v.version_id,v.stix_id,v.payload||jsonb_build_object('description','synthetic proof'),(SELECT min(id) FROM cti.raw_documents WHERE source_id IN (SELECT id FROM cti.data_sources WHERE owner_organization_id=1))
 FROM cti.stix_object_versions v JOIN cti.object_access_policies p ON p.version_id=v.version_id AND p.owner_organization_id=1 ORDER BY v.version_id LIMIT 1;
INSERT INTO cti.stix_version_conflicts(id,existing_version_id,stix_id,incoming_payload,document_id) OVERRIDING SYSTEM VALUE
 SELECT 900000000492,v.version_id,v.stix_id,v.payload||jsonb_build_object('description','synthetic proof missing policy'),(SELECT min(id) FROM cti.raw_documents WHERE source_id IN (SELECT id FROM cti.data_sources WHERE owner_organization_id=1))
 FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id) ORDER BY v.version_id LIMIT 1;
DO $t$ BEGIN IF (SELECT count(*) FROM cti.stix_version_conflicts WHERE id IN (900000000491,900000000492))<>2 THEN RAISE EXCEPTION 'Conflict fixtures not created'; END IF; END $t$;
INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at)
 SELECT min(i.id),'validate',gen_random_uuid(),statement_timestamp()+interval '1 hour' FROM cti.stix_ingestion_items i WHERE i.status='imported';
INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at)
 SELECT max(i.id),'validate',gen_random_uuid(),statement_timestamp()-interval '1 hour' FROM cti.stix_ingestion_items i WHERE i.status='imported';
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_proof_dev(); BEGIN
 IF j->'conflict_status' IS DISTINCT FROM '{"open":1}'::jsonb OR j->'leases' IS DISTINCT FROM '{"active":1,"expired":1}'::jsonb THEN RAISE EXCEPTION 'Conflict or lease classification failed'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T94 PASS - same-owner conflict, missing policy denied, active/expired lease'
UPDATE cti.pipeline_read_grants_proof_dev SET expires_at=statement_timestamp()-interval '1 second' WHERE user_id=900000000441;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Expired grant allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
UPDATE cti.pipeline_read_grants_proof_dev SET expires_at=statement_timestamp()+interval '1 hour' WHERE user_id=900000000441;
SAVEPOINT membership_check;
UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=900000000441 AND organization_id=1;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Disabled membership allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO membership_check;
RELEASE membership_check;
DELETE FROM cti.pipeline_read_grants_proof_dev WHERE user_id=900000000441;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_proof_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked grant allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T95 PASS - expiry, membership disable and explicit revocation denied'
ROLLBACK;
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT md5(jsonb_build_array(
 (SELECT count(*) FROM cti.data_sources), (SELECT count(*) FROM cti.raw_documents),
 (SELECT count(*) FROM cti.stix_ingestion_items), (SELECT count(*) FROM cti.stix_version_conflicts),
 (SELECT count(*) FROM cti.v2_ingest_service_events), (SELECT count(*) FROM cti.v2_ingest_work_leases),
 (SELECT jsonb_agg(to_jsonb(g)) FROM cti.v2_mitre_review_gate_dev g),
 (SELECT count(*) FROM cti.v2_mitre_review_events_dev),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id,organization_id) FROM cti.v2_org_memberships m),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id,organization_id,role_id) FROM cti.v2_org_user_roles r),
 (SELECT jsonb_agg(code ORDER BY code) FROM cti.permissions)
)::text) = :'baseline' AS unchanged \gset
\if :unchanged
\echo 'T96 PASS - baseline counts, IAM and MITRE gate unchanged'
\else
DO $$ BEGIN RAISE EXCEPTION 'Post-rollback baseline mismatch'; END $$;
\endif
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_pipeline_proof_owner_dev')
 OR to_regclass('cti.pipeline_read_grants_proof_dev') IS NOT NULL
 OR to_regprocedure('cti.pipeline_summary_proof_dev()') IS NOT NULL
 OR EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='cti' AND policyname IN ('pipeline_proof_grants','pipeline_proof_read'))
 THEN RAISE EXCEPTION 'Proof objects remain'; END IF;
END $t$;
ROLLBACK;
\echo 'STAGE 9 PIPELINE AUTHORIZATION PROOF VERIFIED - ROLLBACK ONLY'
