\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 9 - PIPELINE DEV INSTALL - PRECOMMIT TESTS'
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
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_pipeline_read_owner_dev')
 OR to_regclass('cti.pipeline_read_grants_dev') IS NOT NULL
 OR to_regprocedure('cti.pipeline_summary_dev()') IS NOT NULL
 OR to_regclass('cti.pipeline_grant_events_dev') IS NOT NULL
 OR to_regprocedure('cti.pipeline_grant_dev(bigint,bigint,name,integer,text)') IS NOT NULL
 OR to_regprocedure('cti.pipeline_revoke_dev(bigint,bigint,text)') IS NOT NULL
 OR to_regprocedure('cti.pipeline_invalidate_dev()') IS NOT NULL
 OR to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL
 THEN RAISE EXCEPTION 'Missing dependency or proof objects already present'; END IF;
 IF (SELECT count(*) FROM cti.v2_db_actor_bindings WHERE enabled AND (db_role,user_id) IN (('cti_api_demo_login'::name,1),('cti_api_analyst_dev'::name,900000000441),('cti_api_foreign_dev'::name,900000000442)))<>3 THEN RAISE EXCEPTION 'Fixture actor bindings changed'; END IF;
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
 IF EXISTS(SELECT 1 FROM cti.data_sources WHERE id IN (900000000491,900000000492,900000000493))
 OR EXISTS(SELECT 1 FROM cti.raw_documents WHERE id IN (900000000491,900000000492,900000000493))
 OR EXISTS(SELECT 1 FROM cti.stix_ingestion_items WHERE id IN (900000000491,900000000492,900000000493))
 OR EXISTS(SELECT 1 FROM cti.stix_version_conflicts WHERE id IN (900000000491,900000000492,900000000493))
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
-- Dedicated NOLOGIN summary owner; no service memberships.
CREATE ROLE cti_pipeline_read_owner_dev NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_pipeline_read_owner_dev;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev() TO cti_pipeline_read_owner_dev;
CREATE TABLE cti.pipeline_read_grants_dev (
 user_id bigint NOT NULL REFERENCES cti.users(id),
 organization_id bigint NOT NULL REFERENCES cti.organizations(id),
 db_role_oid oid NOT NULL,
 expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
 PRIMARY KEY(user_id,organization_id)
);
ALTER TABLE cti.pipeline_read_grants_dev ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.pipeline_read_grants_dev FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.pipeline_read_grants_dev FROM PUBLIC;
CREATE POLICY pipeline_read_grants_select_dev ON cti.pipeline_read_grants_dev FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT ON cti.pipeline_read_grants_dev TO cti_pipeline_read_owner_dev;
GRANT SELECT (id,owner_organization_id) ON cti.data_sources TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.data_sources FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (id,source_id) ON cti.raw_documents TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.raw_documents FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (id,document_id,status,conflict_id) ON cti.stix_ingestion_items TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.stix_ingestion_items FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (id,document_id,existing_version_id,status) ON cti.stix_version_conflicts TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.stix_version_conflicts FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (version_id,owner_organization_id) ON cti.object_access_policies TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.object_access_policies FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (stage,event,item_id,document_id) ON cti.v2_ingest_service_events TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.v2_ingest_service_events FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
GRANT SELECT (item_id,stage,expires_at) ON cti.v2_ingest_work_leases TO cti_pipeline_read_owner_dev;
CREATE POLICY pipeline_metadata_select_dev ON cti.v2_ingest_work_leases FOR SELECT TO cti_pipeline_read_owner_dev USING (true);
CREATE FUNCTION cti.pipeline_summary_dev() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp'
SET row_security TO 'on'
AS $fn$
DECLARE a record; result jsonb;
BEGIN
 -- No caller-supplied user, organization, SQL or identifier.
 SELECT * INTO a FROM cti.v2_auth_self_access_dev();
 IF NOT FOUND OR NOT COALESCE('source.document.read'=ANY(a.effective_permissions),false) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev g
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
ALTER FUNCTION cti.pipeline_summary_dev() OWNER TO cti_pipeline_read_owner_dev;
REVOKE ALL ON FUNCTION cti.pipeline_summary_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.pipeline_summary_dev() TO cti_api_demo_login,cti_api_analyst_dev,cti_api_foreign_dev;
-- Admin-only lifecycle; not a new catalog permission or service login.
CREATE TABLE cti.pipeline_grant_events_dev (
 event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 event_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 user_id bigint NOT NULL, organization_id bigint NOT NULL, db_role_oid oid NOT NULL,
 expires_at timestamptz NOT NULL,
 action text NOT NULL CHECK(action IN ('grant','revoke','iam_invalidate')),
 reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 256),
 session_login name NOT NULL DEFAULT SESSION_USER
);
ALTER TABLE cti.pipeline_grant_events_dev ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.pipeline_grant_events_dev FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.pipeline_grant_events_dev FROM PUBLIC;
CREATE FUNCTION cti.pipeline_grant_dev(p_user bigint,p_org bigint,p_login name,p_hours integer,p_reason text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS $fn$
DECLARE v_oid oid; v_exp timestamptz;
BEGIN
 IF session_user<>'postgres' OR current_user<>'postgres' OR current_database()<>'cti_api_dev'
 OR current_setting('port')<>'55432' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 OR current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'Pipeline grant denied' USING ERRCODE='42501'; END IF;
 IF p_user IS NULL OR p_org IS NULL OR p_login IS NULL OR p_hours IS NULL OR p_hours NOT BETWEEN 1 AND 24
 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 THEN RAISE EXCEPTION 'Invalid pipeline grant' USING ERRCODE='22023'; END IF;
 LOCK TABLE cti.pipeline_read_grants_dev IN SHARE ROW EXCLUSIVE MODE;
 SELECT r.oid,LEAST(statement_timestamp()+make_interval(hours=>p_hours),m.expires_at) INTO v_oid,v_exp
 FROM cti.v2_db_actor_bindings b JOIN pg_roles r ON r.oid=b.db_role_oid AND r.rolname=b.db_role
 JOIN cti.users u ON u.id=b.user_id AND u.is_active AND NOT u.v2_offboarded
 JOIN cti.v2_org_memberships m ON m.user_id=u.id AND m.organization_id=u.organization_id AND m.enabled
 JOIN cti.organizations o ON o.id=u.organization_id AND o.is_active
 WHERE b.enabled AND b.db_role=p_login AND u.id=p_user AND u.organization_id=p_org
 AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND cti.v2_has_permission(p_user,p_org,'source.document.read');
 IF NOT FOUND OR v_exp IS NULL OR v_exp<=statement_timestamp() THEN RAISE EXCEPTION 'Pipeline grant denied' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev WHERE user_id=p_user AND organization_id=p_org) THEN
 RAISE EXCEPTION 'Revoke prior grant before reissuing' USING ERRCODE='22023'; END IF;
 INSERT INTO cti.pipeline_read_grants_dev(user_id,organization_id,db_role_oid,expires_at) VALUES(p_user,p_org,v_oid,v_exp);
 INSERT INTO cti.pipeline_grant_events_dev(user_id,organization_id,db_role_oid,expires_at,action,reason) VALUES(p_user,p_org,v_oid,v_exp,'grant',btrim(p_reason));
END $fn$;
REVOKE ALL ON FUNCTION cti.pipeline_grant_dev(bigint,bigint,name,integer,text) FROM PUBLIC;
CREATE FUNCTION cti.pipeline_revoke_dev(p_user bigint,p_org bigint,p_reason text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS $fn$
DECLARE n bigint;
BEGIN
 IF session_user<>'postgres' OR current_user<>'postgres' OR current_database()<>'cti_api_dev'
 OR current_setting('port')<>'55432' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 OR current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'Pipeline revoke denied' USING ERRCODE='42501'; END IF;
 IF p_user IS NULL OR p_org IS NULL OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 256 THEN RAISE EXCEPTION 'Invalid pipeline revoke' USING ERRCODE='22023'; END IF;
 LOCK TABLE cti.pipeline_read_grants_dev IN SHARE ROW EXCLUSIVE MODE;
 WITH removed AS (DELETE FROM cti.pipeline_read_grants_dev WHERE user_id=p_user AND organization_id=p_org RETURNING *)
 INSERT INTO cti.pipeline_grant_events_dev(user_id,organization_id,db_role_oid,expires_at,action,reason)
 SELECT user_id,organization_id,db_role_oid,expires_at,'revoke',btrim(p_reason) FROM removed;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n=1;
END $fn$;
REVOKE ALL ON FUNCTION cti.pipeline_revoke_dev(bigint,bigint,text) FROM PUBLIC;
-- Conservative DEV invalidation: any IAM mutation revokes all explicit pipeline grants.
-- No EXECUTE to app roles. This fixed-purpose trigger can only delete the grant table and append audit rows.
CREATE FUNCTION cti.pipeline_invalidate_dev() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS $fn$
BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR TG_TABLE_SCHEMA<>'cti'
 OR TG_LEVEL<>'STATEMENT' OR TG_TABLE_NAME NOT IN ('users','organizations','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles','roles','permissions','role_permissions','v2_groups','v2_group_users','v2_group_roles','v2_privileged_requests')
 THEN RAISE EXCEPTION 'Unexpected pipeline invalidation context'; END IF;
 LOCK TABLE cti.pipeline_read_grants_dev IN SHARE ROW EXCLUSIVE MODE;
 WITH removed AS (DELETE FROM cti.pipeline_read_grants_dev RETURNING *)
 INSERT INTO cti.pipeline_grant_events_dev(user_id,organization_id,db_role_oid,expires_at,action,reason)
 SELECT user_id,organization_id,db_role_oid,expires_at,'iam_invalidate',TG_TABLE_NAME||':'||TG_OP FROM removed;
 RETURN NULL;
END $fn$;
REVOKE ALL ON FUNCTION cti.pipeline_invalidate_dev() FROM PUBLIC;
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.users FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.organizations FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_db_actor_bindings FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_org_memberships FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_org_user_roles FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.roles FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.permissions FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.role_permissions FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_groups FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_group_users FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_group_roles FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
CREATE TRIGGER pipeline_invalidate_dev AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.v2_privileged_requests FOR EACH STATEMENT EXECUTE FUNCTION cti.pipeline_invalidate_dev();
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev'),('cti_pipeline_read_owner_dev')) r(n)
 WHERE has_function_privilege(r.n,'cti.pipeline_grant_dev(bigint,bigint,name,integer,text)','EXECUTE')
 OR has_function_privilege(r.n,'cti.pipeline_revoke_dev(bigint,bigint,text)','EXECUTE')
 OR has_function_privilege(r.n,'cti.pipeline_invalidate_dev()','EXECUTE')
 OR has_table_privilege(r.n,'cti.pipeline_grant_events_dev','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
 OR has_any_column_privilege(r.n,'cti.pipeline_grant_events_dev','SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected lifecycle ACL'; END IF;
END $t$;
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(n)
 CROSS JOIN (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_dev'),('pipeline_grant_events_dev')) t(n)
 WHERE has_table_privilege(r.n,'cti.'||t.n,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
 OR has_any_column_privilege(r.n,'cti.'||t.n,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected application direct pipeline access'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 BEGIN PERFORM cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',1,'unauthorized'); RAISE EXCEPTION 'Application grant unexpectedly executed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.pipeline_revoke_dev(900000000441,1,'unauthorized'); RAISE EXCEPTION 'Application revoke unexpectedly executed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $t$;
RESET SESSION AUTHORIZATION;
SAVEPOINT rehearsal;
-- Owner has only selected metadata columns; check forbidden sensitive columns.
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_pipeline_read_owner_dev' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
 OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_pipeline_read_owner_dev'::regrole OR member='cti_pipeline_read_owner_dev'::regrole)
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.stix_ingestion_items','candidate_payload','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.stix_ingestion_items','validation_issues','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.raw_documents','raw_payload','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.raw_documents','raw_text','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.stix_version_conflicts','incoming_payload','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.v2_ingest_service_events','actor','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.v2_ingest_work_leases','token','SELECT')
 OR has_column_privilege('cti_pipeline_read_owner_dev','cti.data_sources','config','SELECT')
 OR EXISTS(SELECT 1 FROM (VALUES ('data_sources'),('raw_documents'),('stix_ingestion_items'),('stix_version_conflicts'),('object_access_policies'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_dev')) t(n)
 WHERE has_table_privilege('cti_pipeline_read_owner_dev','cti.'||t.n,'INSERT,UPDATE,DELETE,TRUNCATE')
 OR has_any_column_privilege('cti_pipeline_read_owner_dev','cti.'||t.n,'INSERT,UPDATE'))
 THEN RAISE EXCEPTION 'Unsafe owner'; END IF;
 IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unbound admin returned summary'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Access without explicit grant'; END IF;
 IF EXISTS(SELECT 1 FROM (VALUES ('stix_ingestion_items'),('stix_version_conflicts'),('v2_ingest_service_events'),('v2_ingest_work_leases'),('pipeline_read_grants_dev')) t(n)
 WHERE has_table_privilege(session_user,'cti.'||t.n,'SELECT') OR has_any_column_privilege(session_user,'cti.'||t.n,'SELECT')) THEN RAISE EXCEPTION 'Direct access granted'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T91 PASS - all three denied without grant; no direct table access; minimal owner'
-- Explicit test grants only. Source permission is a separate necessary condition.
SELECT cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',1,'rehearsal analyst');
DO $t$ BEGIN
 BEGIN PERFORM cti.pipeline_grant_dev(1,1,'cti_api_demo_login',1,'must deny'); RAISE EXCEPTION 'Viewer granted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',25,'must deny'); RAISE EXCEPTION 'Excess duration accepted'; EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 BEGIN PERFORM cti.pipeline_grant_dev(900000000441,900000000441,'cti_api_analyst_dev',1,'must deny'); RAISE EXCEPTION 'Wrong org granted'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $t$;
INSERT INTO cti.pipeline_read_grants_dev SELECT 1,1,oid,statement_timestamp()+interval '1 hour' FROM pg_roles WHERE rolname='cti_api_demo_login';
INSERT INTO cti.pipeline_read_grants_dev SELECT 900000000442,900000000441,oid,statement_timestamp()+interval '1 hour' FROM pg_roles WHERE rolname='cti_api_foreign_dev';
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_dev(); BEGIN
 IF j IS DISTINCT FROM '{"candidate_status":{"imported":31796,"duplicate":304},"conflict_status":{},"service_events":{"collect:queued":1,"import:claimed":100,"import:duplicate":100,"validate:claimed":100,"validate:validated":100},"leases":{"active":0,"expired":0}}'::jsonb THEN RAISE EXCEPTION 'Summary differs from Q91-Q94 baseline'; END IF;
END $t$;
SELECT cti.pipeline_summary_dev() AS authorized_summary;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Demo without source permission got summary'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign without source permission got summary'; END IF; END $t$;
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
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_dev(); BEGIN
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
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_dev(); BEGIN
 IF j->'conflict_status' IS DISTINCT FROM '{"open":1}'::jsonb OR j->'leases' IS DISTINCT FROM '{"active":1,"expired":1}'::jsonb THEN RAISE EXCEPTION 'Conflict or lease classification failed'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T94 PASS - same-owner conflict, missing policy denied, active/expired lease'
-- Existing proof grant rows are test fixtures only. Remove them via audited lifecycle.
SELECT cti.pipeline_revoke_dev(1,1,'remove synthetic negative fixture');
SELECT cti.pipeline_revoke_dev(900000000442,900000000441,'remove synthetic negative fixture');
UPDATE cti.pipeline_read_grants_dev SET expires_at=statement_timestamp()-interval '1 second' WHERE user_id=900000000441;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Expired grant allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SELECT cti.pipeline_revoke_dev(900000000441,1,'expired grant cleanup');
SELECT cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',1,'membership test');
UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=900000000441 AND organization_id=1;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Disabled membership allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
UPDATE cti.v2_org_memberships SET enabled=true WHERE user_id=900000000441 AND organization_id=1;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Old grant resurrected'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SELECT cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',1,'explicit regrant');
SELECT cti.pipeline_revoke_dev(900000000441,1,'explicit revoke');
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked grant allowed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T95 PASS - expiry, membership invalidation, no resurrection, audited revoke'
-- Existing Foreign actor receives basic Analyst only inside this savepoint, never committed.
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
 SELECT 900000000442,900000000441,id FROM cti.roles WHERE name='CTI v2 Analyst' AND v2_custom_org IS NULL;
SELECT cti.pipeline_grant_dev(900000000441,1,'cti_api_analyst_dev',1,'two tenant rehearsal');
SELECT cti.pipeline_grant_dev(900000000442,900000000441,'cti_api_foreign_dev',1,'two tenant rehearsal');
-- Foreign incoming document referencing org1 existing version must be hidden from both.
INSERT INTO cti.stix_version_conflicts(id,existing_version_id,stix_id,incoming_payload,document_id) OVERRIDING SYSTEM VALUE
 SELECT 900000000493,v.version_id,v.stix_id,v.payload||jsonb_build_object('description','synthetic cross tenant conflict'),900000000491
 FROM cti.stix_object_versions v JOIN cti.object_access_policies p ON p.version_id=v.version_id AND p.owner_organization_id=1 ORDER BY v.version_id LIMIT 1;
INSERT INTO cti.stix_ingestion_items(id,document_id,item_index,candidate_payload,status,validated_at,processed_at,conflict_id) OVERRIDING SYSTEM VALUE
 VALUES(900000000493,900000000491,1,'{}','conflict',statement_timestamp(),statement_timestamp(),900000000493);
INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES ('import','conflict',900000000493,1);
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_dev(); BEGIN
 IF j IS DISTINCT FROM '{"candidate_status":{"queued":1},"conflict_status":{},"service_events":{"collect:queued":1},"leases":{"active":1,"expired":0}}'::jsonb THEN RAISE EXCEPTION 'Authorized foreign scope mismatch'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb:=cti.pipeline_summary_dev(); BEGIN
 IF j IS DISTINCT FROM '{"candidate_status":{"imported":31796,"duplicate":304},"conflict_status":{"open":1},"service_events":{"collect:queued":1,"import:claimed":100,"import:duplicate":100,"validate:claimed":100,"validate:validated":100},"leases":{"active":1,"expired":1}}'::jsonb THEN RAISE EXCEPTION 'Authorized org1 scope mismatch'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T96 PASS - two authorized organizations, cross-owner conflict and event excluded'
-- Test any IAM write invalidates all current grants; includes zero-row updates.
UPDATE cti.v2_org_user_roles SET role_id=role_id WHERE false;
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) OR (SELECT count(*) FROM cti.pipeline_grant_events_dev WHERE action='iam_invalidate')<>3
 OR (SELECT count(*) FROM cti.pipeline_grant_events_dev WHERE action='grant')<>5
 OR (SELECT count(*) FROM cti.pipeline_grant_events_dev WHERE action='revoke')<>4 THEN RAISE EXCEPTION 'Lifecycle audit incomplete'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Invalidated grant still active'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'T97 PASS - conservative IAM invalidation and audit records'
ROLLBACK TO SAVEPOINT rehearsal;
RELEASE SAVEPOINT rehearsal;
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
\echo 'T98 PASS - rehearsal rolled back, baseline counts, IAM and MITRE gate unchanged'
\else
DO $$ BEGIN RAISE EXCEPTION 'Post-rollback baseline mismatch'; END $$;
\endif
DO $t$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) OR EXISTS(SELECT 1 FROM cti.pipeline_grant_events_dev)
 OR (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND t.tgname='pipeline_invalidate_dev' AND NOT t.tgisinternal AND t.tgenabled='O')<>12
 THEN RAISE EXCEPTION 'Unexpected final install state'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.pipeline_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected installed grant'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\if :{?install_pipeline}
\else
\set install_pipeline false
\endif
\if :install_pipeline
COMMIT;
\echo 'STAGE 9 PIPELINE DEV AUTHORIZATION INSTALLED - NO ACTIVE GRANTS'
\else
ROLLBACK;
\echo 'STAGE 9 PIPELINE DEV AUTHORIZATION REHEARSED - ROLLBACK ONLY'
\endif
