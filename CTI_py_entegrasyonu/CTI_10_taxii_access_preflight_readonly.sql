\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 10 - TAXII ACCESS PREFLIGHT - READ ONLY'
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
\echo 'X100 - RLS and table/column ACL metadata only'
SELECT c.relname, c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='cti' AND c.relname IN ('taxii_api_roots', 'taxii_collections', 'taxii_collection_objects', 'collection_permissions', 'taxii_peers', 'taxii_sync_state', 'taxii_release_decisions') ORDER BY c.relname;
SELECT r.role_name,c.relname,
 has_table_privilege(r.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(r.role_name::name,c.oid,'SELECT') AS any_column_select,
 has_table_privilege(r.role_name::name,c.oid,'INSERT') OR has_table_privilege(r.role_name::name,c.oid,'UPDATE') OR has_table_privilege(r.role_name::name,c.oid,'DELETE') AS table_write
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'), ('cti_api_analyst_dev'), ('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND c.relname IN ('taxii_api_roots', 'taxii_collections', 'taxii_collection_objects', 'collection_permissions', 'taxii_peers', 'taxii_sync_state', 'taxii_release_decisions') ORDER BY r.role_name,c.relname;
\echo 'X101 - Internal/export function ACL metadata; no invocation'
SELECT r.role_name,p.proname, p.prosecdef AS security_definer,
 has_function_privilege(r.role_name::name,p.oid,'EXECUTE') AS can_execute
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
CROSS JOIN (VALUES ('cti_api_demo_login'), ('cti_api_analyst_dev'), ('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND p.proname IN ('can_tenant_read_collection','v2_can_read_peer','v2_has_permission','v2_taxii_release_eligible','is_taxii_export_candidate','v2_approve_taxii_release','v2_revoke_taxii_release')
ORDER BY r.role_name,p.proname;
\echo 'X102 - Admin aggregate inventory, not user or export results'
SELECT (SELECT count(*) FROM cti.taxii_api_roots) AS roots,
 (SELECT count(*) FROM cti.taxii_collections) AS collections,
 (SELECT count(*) FROM cti.taxii_collection_objects) AS collection_rows,
 (SELECT count(*) FROM cti.taxii_collection_objects WHERE removed_at IS NULL) AS active_collection_rows,
 (SELECT count(*) FROM cti.collection_permissions) AS collection_permissions,
 (SELECT count(*) FROM cti.taxii_peers) AS peers,
 (SELECT count(*) FROM cti.taxii_sync_state) AS sync_rows,
 (SELECT count(*) FROM cti.taxii_release_decisions) AS release_decisions;
SELECT c.owner_organization_id,c.enabled AS collection_enabled,r.enabled AS root_enabled,count(*) AS collections
FROM cti.taxii_collections c JOIN cti.taxii_api_roots r ON r.id=c.api_root_id
GROUP BY 1,2,3 ORDER BY 1,2,3;
SELECT decision,count(*) AS decisions,
 count(*) FILTER (WHERE decision='approved' AND approved_at<=statement_timestamp() AND expires_at>statement_timestamp()) AS approved_with_current_time_window
FROM cti.taxii_release_decisions GROUP BY decision ORDER BY decision;
\echo 'X103 - Admin policy counts; not export eligibility'
SELECT visibility,redistribution_allowed,count(*) AS policies
FROM cti.object_access_policies GROUP BY 1,2 ORDER BY 1,2;
SELECT redistribution_allowed,count(*) AS sources FROM cti.data_sources GROUP BY 1 ORDER BY 1;
\echo 'X104 - Pipeline cleanup and MITRE gate'
SELECT count(*) AS remaining_pipeline_grants FROM cti.pipeline_read_grants_dev;
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid
FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo 'X105 - cti_api_demo_login: actual actor and visibility'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_demo_login' OR current_user <> 'cti_api_demo_login'
 OR cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=1::bigint AND a.organization_id=1::bigint AND a.effective_permissions IS NOT NULL)
 THEN RAISE EXCEPTION 'Actor/profile mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role,a.user_id,a.organization_id,
 'taxii.collection.read'=ANY(a.effective_permissions) AS collection_read,
 'taxii.collection.manage'=ANY(a.effective_permissions) AS collection_manage,
 'taxii.export.approve'=ANY(a.effective_permissions) AS export_approve,
 'stix.object.export'=ANY(a.effective_permissions) AS stix_export
FROM cti.v2_auth_self_access_dev() a;
SELECT has_table_privilege(current_user,'cti.taxii_api_roots','SELECT') AND row_security_active('cti.taxii_api_roots'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_api_roots' AS table_name,count(*) AS visible_rows FROM cti.taxii_api_roots;
\else
\echo 'taxii_api_roots: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collections','SELECT') AND row_security_active('cti.taxii_collections'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collections' AS table_name,count(*) AS visible_rows FROM cti.taxii_collections;
\else
\echo 'taxii_collections: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collection_objects','SELECT') AND row_security_active('cti.taxii_collection_objects'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collection_objects' AS table_name,count(*) AS visible_rows FROM cti.taxii_collection_objects WHERE removed_at IS NULL;
\else
\echo 'taxii_collection_objects: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.collection_permissions','SELECT') AND row_security_active('cti.collection_permissions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'collection_permissions' AS table_name,count(*) AS visible_rows FROM cti.collection_permissions;
\else
\echo 'collection_permissions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_peers','SELECT') AND row_security_active('cti.taxii_peers'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_peers' AS table_name,count(*) AS visible_rows FROM cti.taxii_peers;
\else
\echo 'taxii_peers: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_sync_state','SELECT') AND row_security_active('cti.taxii_sync_state'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_sync_state' AS table_name,count(*) AS visible_rows FROM cti.taxii_sync_state;
\else
\echo 'taxii_sync_state: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_release_decisions','SELECT') AND row_security_active('cti.taxii_release_decisions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_release_decisions' AS table_name,count(*) AS visible_rows FROM cti.taxii_release_decisions;
\else
\echo 'taxii_release_decisions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
RESET SESSION AUTHORIZATION;
\echo 'X105 - cti_api_analyst_dev: actual actor and visibility'
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_analyst_dev' OR current_user <> 'cti_api_analyst_dev'
 OR cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000441::bigint AND a.organization_id=1::bigint AND a.effective_permissions IS NOT NULL)
 THEN RAISE EXCEPTION 'Actor/profile mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role,a.user_id,a.organization_id,
 'taxii.collection.read'=ANY(a.effective_permissions) AS collection_read,
 'taxii.collection.manage'=ANY(a.effective_permissions) AS collection_manage,
 'taxii.export.approve'=ANY(a.effective_permissions) AS export_approve,
 'stix.object.export'=ANY(a.effective_permissions) AS stix_export
FROM cti.v2_auth_self_access_dev() a;
SELECT has_table_privilege(current_user,'cti.taxii_api_roots','SELECT') AND row_security_active('cti.taxii_api_roots'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_api_roots' AS table_name,count(*) AS visible_rows FROM cti.taxii_api_roots;
\else
\echo 'taxii_api_roots: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collections','SELECT') AND row_security_active('cti.taxii_collections'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collections' AS table_name,count(*) AS visible_rows FROM cti.taxii_collections;
\else
\echo 'taxii_collections: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collection_objects','SELECT') AND row_security_active('cti.taxii_collection_objects'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collection_objects' AS table_name,count(*) AS visible_rows FROM cti.taxii_collection_objects WHERE removed_at IS NULL;
\else
\echo 'taxii_collection_objects: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.collection_permissions','SELECT') AND row_security_active('cti.collection_permissions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'collection_permissions' AS table_name,count(*) AS visible_rows FROM cti.collection_permissions;
\else
\echo 'collection_permissions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_peers','SELECT') AND row_security_active('cti.taxii_peers'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_peers' AS table_name,count(*) AS visible_rows FROM cti.taxii_peers;
\else
\echo 'taxii_peers: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_sync_state','SELECT') AND row_security_active('cti.taxii_sync_state'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_sync_state' AS table_name,count(*) AS visible_rows FROM cti.taxii_sync_state;
\else
\echo 'taxii_sync_state: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_release_decisions','SELECT') AND row_security_active('cti.taxii_release_decisions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_release_decisions' AS table_name,count(*) AS visible_rows FROM cti.taxii_release_decisions;
\else
\echo 'taxii_release_decisions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
RESET SESSION AUTHORIZATION;
\echo 'X105 - cti_api_foreign_dev: actual actor and visibility'
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_foreign_dev' OR current_user <> 'cti_api_foreign_dev'
 OR cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR (SELECT count(*) FROM cti.v2_auth_self_access_dev()) <> 1
 OR NOT EXISTS (SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000442::bigint AND a.organization_id=900000000441::bigint AND a.effective_permissions IS NOT NULL)
 THEN RAISE EXCEPTION 'Actor/profile mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role,a.user_id,a.organization_id,
 'taxii.collection.read'=ANY(a.effective_permissions) AS collection_read,
 'taxii.collection.manage'=ANY(a.effective_permissions) AS collection_manage,
 'taxii.export.approve'=ANY(a.effective_permissions) AS export_approve,
 'stix.object.export'=ANY(a.effective_permissions) AS stix_export
FROM cti.v2_auth_self_access_dev() a;
SELECT has_table_privilege(current_user,'cti.taxii_api_roots','SELECT') AND row_security_active('cti.taxii_api_roots'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_api_roots' AS table_name,count(*) AS visible_rows FROM cti.taxii_api_roots;
\else
\echo 'taxii_api_roots: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collections','SELECT') AND row_security_active('cti.taxii_collections'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collections' AS table_name,count(*) AS visible_rows FROM cti.taxii_collections;
\else
\echo 'taxii_collections: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_collection_objects','SELECT') AND row_security_active('cti.taxii_collection_objects'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_collection_objects' AS table_name,count(*) AS visible_rows FROM cti.taxii_collection_objects WHERE removed_at IS NULL;
\else
\echo 'taxii_collection_objects: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.collection_permissions','SELECT') AND row_security_active('cti.collection_permissions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'collection_permissions' AS table_name,count(*) AS visible_rows FROM cti.collection_permissions;
\else
\echo 'collection_permissions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_peers','SELECT') AND row_security_active('cti.taxii_peers'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_peers' AS table_name,count(*) AS visible_rows FROM cti.taxii_peers;
\else
\echo 'taxii_peers: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_sync_state','SELECT') AND row_security_active('cti.taxii_sync_state'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_sync_state' AS table_name,count(*) AS visible_rows FROM cti.taxii_sync_state;
\else
\echo 'taxii_sync_state: skipped (full SELECT or active RLS unavailable); not zero'
\endif
SELECT has_table_privilege(current_user,'cti.taxii_release_decisions','SELECT') AND row_security_active('cti.taxii_release_decisions'::regclass) AS safe_count \gset
\if :safe_count
SELECT 'taxii_release_decisions' AS table_name,count(*) AS visible_rows FROM cti.taxii_release_decisions;
\else
\echo 'taxii_release_decisions: skipped (full SELECT or active RLS unavailable); not zero'
\endif
RESET SESSION AUTHORIZATION;
ROLLBACK;
\echo 'STAGE 10 TAXII ACCESS PREFLIGHT COMPLETE - READ ONLY; NOT ACCEPTANCE'
