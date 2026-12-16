\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 14 - MAIN INTEGRATION PREFLIGHT - ADMIN DIAGNOSTIC ONLY'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='60s';
SET LOCAL lock_timeout='3s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$
BEGIN
 IF NOT ((current_database()='cti_platformu_vt' AND current_setting('port')='5432') OR
         (current_database()='cti_api_dev' AND current_setting('port')='55432'))
    OR session_user<>'postgres' OR current_user<>'postgres'
    OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
    OR current_setting('transaction_read_only')<>'on'
    OR current_setting('transaction_isolation')<>'repeatable read'
 THEN RAISE EXCEPTION 'Unexpected database, server, actor or transaction mode'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper) THEN
 RAISE EXCEPTION 'Expected local administrative diagnostic account'; END IF;
END $guard$;
\echo 'T140 - environment and catalog'
SELECT current_database() AS db, current_setting('port') AS port,
 current_setting('server_version_num') AS server_version_num,
 current_setting('transaction_read_only') AS read_only,
 statement_timestamp() AS observed_at;
SELECT count(*) FILTER(WHERE relkind IN ('r','p')) AS tables,
 count(*) FILTER(WHERE relkind IN ('r','p') AND relrowsecurity) AS rls_tables,
 count(*) FILTER(WHERE relkind IN ('r','p') AND relforcerowsecurity) AS forced_rls_tables,
 count(*) FILTER(WHERE relkind='v') AS views
 FROM pg_class WHERE relnamespace='cti'::regnamespace;
SELECT (SELECT count(*) FROM pg_proc WHERE pronamespace='cti'::regnamespace AND prokind='f') AS functions,
 (SELECT count(*) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid WHERE c.relnamespace='cti'::regnamespace) AS policies,
 (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='cti'::regnamespace AND NOT t.tgisinternal) AS triggers;
\echo 'T141 - application functions and security attributes (no bodies)'
SELECT p.proname,pg_get_function_identity_arguments(p.oid) AS args,
 pg_get_userbyid(p.proowner) AS owner_name,p.prosecdef AS security_definer,
 md5(pg_get_functiondef(p.oid)) AS definition_md5,
 has_function_privilege('cti_tenant_reader',p.oid,'EXECUTE') AS tenant_execute
FROM pg_proc p WHERE p.pronamespace='cti'::regnamespace AND p.prokind='f'
 AND (p.proname IN ('v2_actor_id','v2_has_membership','v2_has_permission','v2_can_read_version','v2_marking_allowed','v2_privileged_expected','v2_lifecycle_maintenance_gate','can_tenant_read_collection','list_tenant_stix_versions') OR p.proname LIKE '%\_dev' ESCAPE '\')
 ORDER BY p.proname,args;
SELECT c.relname,c.relrowsecurity,c.relforcerowsecurity,
 has_table_privilege('cti_tenant_reader',c.oid,'SELECT') AS tenant_table_select,
 has_any_column_privilege('cti_tenant_reader',c.oid,'SELECT') AS tenant_any_column_select
 FROM pg_class c WHERE c.relnamespace='cti'::regnamespace AND c.relkind IN ('r','p')
 AND (c.relname LIKE '%\_dev' ESCAPE '\' OR c.relname IN ('audit_logs','users','v2_db_actor_bindings','stix_object_versions','data_sources','collection_runs','v2_privileged_requests','v2_privileged_authorities')) ORDER BY c.relname;
\echo 'T142 - IAM inventory, no account identities or credential contents'
SELECT (SELECT count(*) FROM cti.organizations) AS organizations,
 (SELECT count(*) FROM cti.organizations WHERE is_active) AS active_orgs,
 (SELECT count(*) FROM cti.users) AS users,
 (SELECT count(*) FROM cti.users WHERE is_active AND NOT v2_offboarded) AS active_users,
 (SELECT count(*) FROM cti.users WHERE lower(email) LIKE '%@example.invalid') AS example_invalid_users,
 (SELECT count(*) FROM cti.v2_org_memberships) AS memberships,
 (SELECT count(*) FROM cti.v2_org_memberships WHERE enabled AND (expires_at IS NULL OR expires_at>statement_timestamp())) AS membership_rows_in_window,
 (SELECT count(*) FROM cti.v2_org_user_roles) AS direct_role_rows,
 (SELECT count(*) FROM cti.v2_groups) AS groups;
SELECT count(*) AS actor_bindings, count(*) FILTER(WHERE b.enabled) AS enabled_bindings,
 count(*) FILTER(WHERE b.enabled AND r.oid=b.db_role_oid AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)) AS enabled_matching_safe_role_attrs,
 count(*) FILTER(WHERE b.enabled AND (r.oid IS NULL OR r.oid<>b.db_role_oid)) AS enabled_missing_or_oid_mismatch
 FROM cti.v2_db_actor_bindings b LEFT JOIN pg_roles r ON r.rolname=b.db_role;
SELECT count(*) AS catalog_roles, count(*) FILTER(WHERE v2_custom_org IS NULL) AS built_in_roles,
 count(*) FILTER(WHERE v2_custom_org IS NOT NULL AND NOT v2_custom_retired) AS active_custom_roles FROM cti.roles;
SELECT p.code, count(rp.role_id) AS role_links FROM cti.permissions p LEFT JOIN cti.role_permissions rp ON rp.permission_id=p.id GROUP BY p.code ORDER BY p.code;
SELECT (SELECT count(*) FROM cti.v2_privileged_authorities) AS authority_rows,
 (SELECT count(*) FROM cti.v2_authority_custodians) AS custodian_rows,
 (SELECT count(*) FROM cti.v2_authority_proposals) AS proposal_rows,
 (SELECT count(*) FROM cti.v2_privileged_requests) AS request_rows,
 (SELECT count(*) FROM cti.v2_org_user_roles WHERE v2_privileged_request_id IS NOT NULL) AS privileged_assignment_rows,
 (SELECT count(*) FROM cti.v2_operator_authorizations WHERE revoked_at IS NULL AND valid_from<=statement_timestamp() AND valid_until>statement_timestamp()) AS operator_rows_in_window;
SELECT status,count(*) AS requests FROM cti.v2_privileged_requests GROUP BY status ORDER BY status;
\echo 'T143 - STIX, marking and source inventory (not actor visibility)'
SELECT (SELECT count(*) FROM cti.stix_objects) AS objects,
 (SELECT count(*) FROM cti.stix_object_versions) AS versions,
 (SELECT count(*) FROM cti.object_access_policies) AS policies,
 (SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)) AS versions_without_policy,
 (SELECT count(*) FROM cti.object_access_policies WHERE redistribution_allowed) AS redistribution_flag_rows,
 (SELECT count(*) FROM cti.organization_object_grants) AS org_grants,
 (SELECT count(*) FROM cti.v2_marking_clearances) AS clearances,
 (SELECT count(DISTINCT m.version_id) FROM cti.object_markings m LEFT JOIN cti.marking_share_rules r ON r.marking_ref=m.marking_ref WHERE r.marking_ref IS NULL) AS versions_with_unknown_marking;
SELECT visibility,count(*) FROM cti.object_access_policies GROUP BY visibility ORDER BY visibility;
SELECT source_type,count(*) AS sources,count(*) FILTER(WHERE enabled) AS enabled_sources FROM cti.data_sources GROUP BY source_type ORDER BY source_type;
SELECT status,count(*) AS items FROM cti.stix_ingestion_items GROUP BY status ORDER BY status;
SELECT (SELECT count(*) FROM cti.raw_documents) AS raw_documents,
 (SELECT count(*) FROM cti.collection_runs) AS runs,
 (SELECT count(*) FROM cti.v2_ingest_service_events) AS service_events,
 (SELECT count(*) FROM cti.v2_ingest_work_leases WHERE expires_at>statement_timestamp()) AS leases_in_window,
 (SELECT count(*) FROM cti.taxii_collections) AS taxii_collections,
 (SELECT count(*) FROM cti.taxii_release_decisions) AS release_decisions,
 (SELECT count(*) FROM cti.audit_logs) AS audit_rows;
\echo 'T144 - dev-only state, when present'
SELECT to_regclass('cti.v2_mitre_review_gate_dev') IS NOT NULL AS has_gate,
 to_regclass('cti.pipeline_read_grants_dev') IS NOT NULL AS has_pipeline \gset
\if :has_gate
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\else
\echo 'No dev MITRE review gate'
\endif
\if :has_pipeline
SELECT count(*) AS pipeline_grant_rows FROM cti.pipeline_read_grants_dev;
\else
\echo 'No dev pipeline grant table'
\endif
\echo 'T145 - local sessions and disposable database inventory (no SQL text)'
SELECT backend_type,state,count(*) AS sessions FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() GROUP BY backend_type,state ORDER BY backend_type,state;
SELECT count(*) AS prior_test_database_names FROM pg_database WHERE datname ~ '^cti(47|48|[0-9]+[a-z]*)_test_[0-9a-f]+$';
ROLLBACK;
\echo 'STAGE 14 MAIN INTEGRATION PREFLIGHT COMPLETE - READ ONLY; NOT MIGRATION OR ACCEPTANCE'
