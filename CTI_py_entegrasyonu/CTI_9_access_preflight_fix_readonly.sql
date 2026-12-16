\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 9 - READ ONLY ACCESS PREFLIGHT (SELF ACCESS FIX)'
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL statement_timeout = '30s';
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
SET LOCAL row_security = on;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
 RAISE EXCEPTION 'Wrong test environment'; END IF;
END $guard$;
\echo 'P90 - Table and RLS metadata (no record contents)'
SELECT c.relname AS table_name, c.relrowsecurity AS rls_enabled,
 c.relforcerowsecurity AS rls_forced
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='cti' AND c.relname IN ('data_sources','collection_runs','raw_documents','stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases')
ORDER BY c.relname;
\echo 'P91 - Existing SELECT privileges (no grant changes)'
SELECT r.role_name, c.relname AS table_name,
 has_table_privilege(r.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(r.role_name::name,c.oid,'SELECT') AS any_column_select
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND c.relname IN ('data_sources','collection_runs','raw_documents','stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases')
ORDER BY r.role_name,c.relname;
\echo 'P92 - Administrative counts, diagnostic only (not API results)'
SELECT (SELECT count(*) FROM cti.data_sources) AS sources,
 (SELECT count(*) FROM cti.collection_runs) AS runs,
 (SELECT count(*) FROM cti.raw_documents) AS documents,
 (SELECT count(*) FROM cti.stix_ingestion_items) AS candidates,
 (SELECT count(*) FROM cti.stix_version_conflicts) AS conflicts,
 (SELECT count(*) FROM cti.v2_ingest_service_events) AS service_events,
 (SELECT count(*) FROM cti.v2_ingest_work_leases) AS leases;
\echo 'P92b - Source ownership distribution (admin diagnostic only)'
SELECT owner_organization_id, count(*) AS source_count
FROM cti.data_sources GROUP BY owner_organization_id ORDER BY owner_organization_id NULLS LAST;
\echo 'P92c - Internal function and self-access EXECUTE metadata (no grant changes)'
SELECT r.role_name,
 has_function_privilege(r.role_name::name,'cti.v2_has_permission(bigint,bigint,text)','EXECUTE') AS internal_permission_execute,
 has_function_privilege(r.role_name::name,'cti.v2_auth_self_access_dev()','EXECUTE') AS self_access_execute
FROM (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name);
\echo 'P92d - MITRE review gate (diagnostic only; no renewal)'
SELECT active, valid_until, active AND valid_until>statement_timestamp() AS currently_valid
FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo 'P93 - Demo source visibility under actual RLS'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_demo_login' OR current_user <> 'cti_api_demo_login'
 OR cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a
   WHERE a.user_id=1::bigint AND a.organization_id=1::bigint
     AND a.effective_permissions IS NOT NULL)
 OR NOT row_security_active('cti.data_sources'::regclass)
 OR NOT row_security_active('cti.collection_runs'::regclass)
 OR NOT row_security_active('cti.raw_documents'::regclass) THEN
 RAISE EXCEPTION 'Actor or RLS mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role, a.user_id AS actor_id,
 a.organization_id AS primary_org_id,
 'source.document.read'=ANY(a.effective_permissions) AS primary_source_permission,
 (SELECT count(*) FROM cti.data_sources) AS visible_sources,
 (SELECT count(*) FROM cti.collection_runs) AS visible_runs,
 (SELECT count(*) FROM cti.raw_documents) AS visible_documents
FROM cti.v2_auth_self_access_dev() a;
RESET SESSION AUTHORIZATION;
\echo 'P93 - Analyst source visibility under actual RLS'
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_analyst_dev' OR current_user <> 'cti_api_analyst_dev'
 OR cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a
   WHERE a.user_id=900000000441::bigint AND a.organization_id=1::bigint
     AND a.effective_permissions IS NOT NULL)
 OR NOT row_security_active('cti.data_sources'::regclass)
 OR NOT row_security_active('cti.collection_runs'::regclass)
 OR NOT row_security_active('cti.raw_documents'::regclass) THEN
 RAISE EXCEPTION 'Actor or RLS mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role, a.user_id AS actor_id,
 a.organization_id AS primary_org_id,
 'source.document.read'=ANY(a.effective_permissions) AS primary_source_permission,
 (SELECT count(*) FROM cti.data_sources) AS visible_sources,
 (SELECT count(*) FROM cti.collection_runs) AS visible_runs,
 (SELECT count(*) FROM cti.raw_documents) AS visible_documents
FROM cti.v2_auth_self_access_dev() a;
RESET SESSION AUTHORIZATION;
\echo 'P93 - Foreign source visibility under actual RLS'
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_foreign_dev' OR current_user <> 'cti_api_foreign_dev'
 OR cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a
   WHERE a.user_id=900000000442::bigint AND a.organization_id=900000000441::bigint
     AND a.effective_permissions IS NOT NULL)
 OR NOT row_security_active('cti.data_sources'::regclass)
 OR NOT row_security_active('cti.collection_runs'::regclass)
 OR NOT row_security_active('cti.raw_documents'::regclass) THEN
 RAISE EXCEPTION 'Actor or RLS mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role, a.user_id AS actor_id,
 a.organization_id AS primary_org_id,
 'source.document.read'=ANY(a.effective_permissions) AS primary_source_permission,
 (SELECT count(*) FROM cti.data_sources) AS visible_sources,
 (SELECT count(*) FROM cti.collection_runs) AS visible_runs,
 (SELECT count(*) FROM cti.raw_documents) AS visible_documents
FROM cti.v2_auth_self_access_dev() a;
RESET SESSION AUTHORIZATION;
ROLLBACK;
\echo 'STAGE 9 ACCESS PREFLIGHT FIX COMPLETE - READ ONLY; NOT ACCEPTANCE'
