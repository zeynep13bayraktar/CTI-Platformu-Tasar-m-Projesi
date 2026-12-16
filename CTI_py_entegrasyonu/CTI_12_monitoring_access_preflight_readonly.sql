\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 12 - MONITORING ACCESS PREFLIGHT - ADMIN DIAGNOSTIC ONLY'
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL statement_timeout='30s';
SET LOCAL lock_timeout='3s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$
BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432'
 OR session_user<>'postgres' OR current_user<>'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
  RAISE EXCEPTION 'Wrong test environment'; END IF;
 IF to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL THEN
  RAISE EXCEPTION 'Missing self access function'; END IF;
END $guard$;
\echo 'M120 - monitoring table ACL and RLS metadata (administrative only)'
SELECT r.role_name,c.relname,c.relrowsecurity AS rls_enabled,c.relforcerowsecurity AS rls_forced,
 has_table_privilege(r.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(r.role_name::name,c.oid,'SELECT') AS any_column_select,
 has_table_privilege(r.role_name::name,c.oid,'INSERT, UPDATE, DELETE, TRUNCATE') OR
 has_any_column_privilege(r.role_name::name,c.oid,'INSERT, UPDATE') AS any_write
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND c.relname IN ('audit_logs','pipeline_grant_events_dev','v2_root_transition_events',
 'data_sources','collection_runs','stix_ingestion_items','v2_ingest_service_events','v2_ingest_work_leases',
 'taxii_peers','taxii_sync_state','pipeline_read_grants_dev')
ORDER BY r.role_name,c.relname;
\echo 'M121 - audit permission catalog and existing SELECT policies; no invocation'
SELECT p.code, count(rp.role_id) AS role_links
FROM cti.permissions p LEFT JOIN cti.role_permissions rp ON rp.permission_id=p.id
WHERE p.code='audit.read' GROUP BY p.code;
SELECT r.name AS role_name,r.v2_custom_org,r.v2_custom_retired
FROM cti.roles r JOIN cti.role_permissions rp ON rp.role_id=r.id
JOIN cti.permissions p ON p.id=rp.permission_id WHERE p.code='audit.read' ORDER BY r.name;
SELECT tablename,policyname,roles,cmd,permissive,qual FROM pg_policies
WHERE schemaname='cti' AND tablename IN ('audit_logs','pipeline_grant_events_dev','v2_root_transition_events')
AND cmd IN ('SELECT','ALL') ORDER BY tablename,policyname;
\echo 'M122 - audit inventory by recorded organization, actor kind and outcome (no record contents)'
SELECT organization_id,actor_kind,event_status,count(*) AS events,
 min(occurred_at) AS first_recorded_at,max(occurred_at) AS last_recorded_at,
 count(*) FILTER(WHERE retention_until IS NOT NULL AND retention_until<=statement_timestamp()) AS retention_window_elapsed
FROM cti.audit_logs GROUP BY organization_id,actor_kind,event_status
ORDER BY organization_id NULLS LAST,actor_kind,event_status;
SELECT organization_id,action,count(*) AS events,max(event_at) AS last_recorded_at
FROM cti.pipeline_grant_events_dev GROUP BY organization_id,action ORDER BY organization_id,action;
SELECT organization_id,action,count(*) AS events,max(occurred_at) AS last_recorded_at
FROM cti.v2_root_transition_events GROUP BY organization_id,action ORDER BY organization_id,action;
\echo 'M123 - source run history and service event lineage (not live process health)'
SELECT s.owner_organization_id,r.status,count(*) AS recorded_runs,
 max(r.started_at) AS latest_start,max(r.finished_at) AS latest_finish
FROM cti.collection_runs r LEFT JOIN cti.data_sources s ON s.id=r.source_id
GROUP BY s.owner_organization_id,r.status ORDER BY s.owner_organization_id NULLS LAST,r.status;
WITH mapped AS (
 SELECT e.stage,e.event,e.occurred_at,s.owner_organization_id
 FROM cti.v2_ingest_service_events e
 LEFT JOIN cti.stix_ingestion_items i ON e.document_id IS NULL AND e.item_id=i.id
 LEFT JOIN cti.raw_documents d ON d.id=CASE
 WHEN e.document_id IS NOT NULL AND e.item_id IS NULL THEN e.document_id
 WHEN e.document_id IS NULL AND e.item_id IS NOT NULL THEN i.document_id ELSE NULL END
 LEFT JOIN cti.data_sources s ON s.id=d.source_id
)
SELECT owner_organization_id,stage,event,count(*) AS recorded_events,max(occurred_at) AS latest_event
FROM mapped GROUP BY owner_organization_id,stage,event ORDER BY owner_organization_id NULLS LAST,stage,event;
SELECT s.owner_organization_id,l.stage,count(*) AS leases,
 count(*) FILTER (WHERE l.expires_at>statement_timestamp()) AS active,
 count(*) FILTER (WHERE l.expires_at<=statement_timestamp()) AS expired
FROM cti.v2_ingest_work_leases l LEFT JOIN cti.stix_ingestion_items i ON i.id=l.item_id
LEFT JOIN cti.raw_documents d ON d.id=i.document_id LEFT JOIN cti.data_sources s ON s.id=d.source_id
GROUP BY s.owner_organization_id,l.stage ORDER BY s.owner_organization_id NULLS LAST,l.stage;
SELECT (SELECT count(*) FROM cti.taxii_peers) AS recorded_peers,
 count(*) AS sync_rows,max(last_success_at) AS latest_recorded_sync_success,
 count(*) FILTER(WHERE last_error IS NOT NULL) AS rows_with_recorded_error
FROM cti.taxii_sync_state;
\echo 'M124 - real actor self-access and audit ACL only; no audit content reads as tenant'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $actor$
BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR
 (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
 SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=1 AND a.organization_id=1) THEN
 RAISE EXCEPTION 'Unexpected actor or self profile'; END IF;
END $actor$;
SELECT session_user AS actor_role,user_id,organization_id,
 'audit.read'=ANY(effective_permissions) AS audit_read,
 'source.document.read'=ANY(effective_permissions) AS source_read,
 'taxii.collection.read'=ANY(effective_permissions) AS collection_read,
 row_security_active('cti.audit_logs'::regclass) AS audit_rls_active,
 has_table_privilege(session_user,'cti.audit_logs','SELECT') AS audit_table_select,
 has_any_column_privilege(session_user,'cti.audit_logs','SELECT') AS audit_column_select
FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $actor$
BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint OR
 (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
 SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000441 AND a.organization_id=1) THEN
 RAISE EXCEPTION 'Unexpected actor or self profile'; END IF;
END $actor$;
SELECT session_user AS actor_role,user_id,organization_id,
 'audit.read'=ANY(effective_permissions) AS audit_read,
 'source.document.read'=ANY(effective_permissions) AS source_read,
 'taxii.collection.read'=ANY(effective_permissions) AS collection_read,
 row_security_active('cti.audit_logs'::regclass) AS audit_rls_active,
 has_table_privilege(session_user,'cti.audit_logs','SELECT') AS audit_table_select,
 has_any_column_privilege(session_user,'cti.audit_logs','SELECT') AS audit_column_select
FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $actor$
BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR
 (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
 SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000442 AND a.organization_id=900000000441) THEN
 RAISE EXCEPTION 'Unexpected actor or self profile'; END IF;
END $actor$;
SELECT session_user AS actor_role,user_id,organization_id,
 'audit.read'=ANY(effective_permissions) AS audit_read,
 'source.document.read'=ANY(effective_permissions) AS source_read,
 'taxii.collection.read'=ANY(effective_permissions) AS collection_read,
 row_security_active('cti.audit_logs'::regclass) AS audit_rls_active,
 has_table_privilege(session_user,'cti.audit_logs','SELECT') AS audit_table_select,
 has_any_column_privilege(session_user,'cti.audit_logs','SELECT') AS audit_column_select
FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
\echo 'M125 - local database response and previous test cleanup (no remote checks)'
SELECT statement_timestamp() AS db_response_at, current_setting('server_version_num') AS server_version_num,
 (SELECT count(*) FROM cti.pipeline_read_grants_dev) AS pipeline_grant_rows,
 (SELECT count(*) FROM cti.v2_privileged_authorities) AS authority_rows,
 (SELECT count(*) FROM cti.v2_privileged_requests) AS privileged_requests,
 (SELECT count(*) FROM pg_database WHERE datname ~ '^cti(10gov|11iam)_test_[0-9a-f]{16}$') AS prior_clone_count;
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid
FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo 'STAGE 12 MONITORING ACCESS PREFLIGHT COMPLETE - READ ONLY; NOT ACCEPTANCE'
