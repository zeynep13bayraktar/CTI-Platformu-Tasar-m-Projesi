\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 11 - IAM ACCESS PREFLIGHT - ADMIN DIAGNOSTIC ONLY'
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
\echo 'I110 - IAM table ACL and RLS metadata; administrative only'
SELECT r.role_name,c.relname,c.relrowsecurity AS rls_enabled,c.relforcerowsecurity AS rls_forced,
 has_table_privilege(r.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(r.role_name::name,c.oid,'SELECT') AS any_column_select,
 has_table_privilege(r.role_name::name,c.oid,'INSERT, UPDATE, DELETE, TRUNCATE') OR
 has_any_column_privilege(r.role_name::name,c.oid,'INSERT, UPDATE') AS any_write
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND c.relname IN (
 'users','organizations','roles','permissions','role_permissions','v2_org_memberships','v2_org_user_roles',
 'v2_groups','v2_group_users','v2_group_roles','v2_privileged_authorities','v2_privileged_requests',
 'v2_authority_custodians','v2_authority_proposals','v2_marking_clearances','v2_object_restrictions',
 'v2_authorized_members','v2_foreign_group_consents','marking_share_rules','object_access_policies')
ORDER BY r.role_name,c.relname;
\echo 'I111 - organization-scoped administrative counts, not API visibility'
SELECT o.id AS organization_id,o.is_active AS active,
 (SELECT count(*) FROM cti.users u WHERE u.organization_id=o.id) AS primary_accounts,
 (SELECT count(*) FROM cti.users u WHERE u.organization_id=o.id AND u.is_active AND NOT u.v2_offboarded) AS active_primary_accounts,
 (SELECT count(*) FROM cti.v2_org_memberships m WHERE m.organization_id=o.id) AS recorded_memberships,
 (SELECT count(*) FROM cti.v2_org_memberships m WHERE m.organization_id=o.id AND cti.v2_has_membership(m.user_id,m.organization_id)) AS effective_memberships,
 (SELECT count(*) FROM cti.v2_groups g WHERE g.organization_id=o.id) AS groups,
 (SELECT count(*) FROM cti.v2_groups g WHERE g.organization_id=o.id AND g.enabled) AS enabled_groups,
 (SELECT count(*) FROM cti.v2_org_user_roles a WHERE a.organization_id=o.id) AS recorded_direct_assignments,
 (SELECT count(*) FROM cti.v2_group_users a WHERE a.organization_id=o.id) AS recorded_group_memberships,
 (SELECT count(*) FROM cti.v2_group_roles a JOIN cti.v2_groups g ON g.id=a.group_id WHERE g.organization_id=o.id) AS recorded_group_roles
FROM cti.organizations o ORDER BY o.id;
\echo 'I112 - role catalog and privilege workflow inventory; assignments are not effective grants'
SELECT r.name AS role_name,r.v2_custom_org,r.v2_custom_retired,
 ARRAY(SELECT p.code FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id ORDER BY p.code) AS permission_codes
FROM cti.roles r ORDER BY r.name;
SELECT o.id AS organization_id,
 (SELECT count(*) FROM cti.v2_privileged_authorities a WHERE a.organization_id=o.id) AS authority_rows,
 (SELECT count(*) FROM cti.v2_authority_custodians a WHERE a.organization_id=o.id) AS custodian_rows,
 (SELECT count(*) FROM cti.v2_authority_proposals a WHERE a.organization_id=o.id) AS authority_proposals,
 (SELECT count(*) FROM cti.v2_privileged_requests a WHERE a.organization_id=o.id) AS privileged_requests,
 (SELECT count(*) FROM cti.v2_privileged_requests a WHERE a.organization_id=o.id AND a.status='approved' AND a.grant_until>statement_timestamp()) AS approved_in_time_window
FROM cti.organizations o ORDER BY o.id;
\echo 'I113 - marking and object restriction inventory; no object IDs or payloads'
SELECT o.id AS organization_id,
 (SELECT count(*) FROM cti.v2_marking_clearances a WHERE a.organization_id=o.id) AS clearance_rows,
 (SELECT count(*) FROM cti.v2_marking_clearances a WHERE a.organization_id=o.id AND (a.expires_at IS NULL OR a.expires_at>statement_timestamp())) AS clearance_in_time_window,
 (SELECT count(*) FROM cti.object_access_policies p WHERE p.owner_organization_id=o.id) AS policies,
 (SELECT count(*) FROM cti.v2_object_restrictions r JOIN cti.object_access_policies p ON p.version_id=r.version_id WHERE p.owner_organization_id=o.id AND r.enabled) AS enabled_restrictions
FROM cti.organizations o ORDER BY o.id;
SELECT count(*) AS marking_rules,count(*) FILTER (WHERE cross_org_allowed) AS cross_org_rules FROM cti.marking_share_rules;
SELECT (SELECT count(*) FROM cti.v2_authorized_members) AS recorded_authorized_members,
 (SELECT count(*) FROM cti.v2_foreign_group_consents) AS recorded_foreign_group_consents;
\echo 'I114 - management RPC ACL metadata only; no invocation'
SELECT r.role_name,p.proname,pg_get_function_identity_arguments(p.oid) AS signature,p.prosecdef AS security_definer,
 has_function_privilege(r.role_name::name,p.oid,'EXECUTE') AS can_execute
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND p.proname IN (
 'v2_manage_account','v2_manage_secondary_membership','v2_create_basic_group','v2_manage_basic_group',
 'v2_grant_basic_role','v2_revoke_basic_role','v2_manage_custom_role','v2_assign_custom_role',
 'v2_request_privileged_role','v2_decide_privileged_role','v2_request_authority','v2_decide_authority',
 'v2_grant_marking_clearance','v2_revoke_marking_clearance','v2_replace_authorized_members','v2_review_authority','v2_review_custom_role')
ORDER BY r.role_name,p.proname,signature;
\echo 'I115 - real actor self-access profiles (no email, auth subject or secrets)'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $actor$
BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR
 (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
 SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=1 AND a.organization_id=1) THEN
 RAISE EXCEPTION 'Unexpected actor or self profile'; END IF;
END $actor$;
SELECT session_user AS actor_role,user_id,organization_id,assigned_roles,effective_permissions,
 ARRAY(SELECT unnest(effective_permissions) INTERSECT SELECT unnest(ARRAY[
 'tenant.user.manage','tenant.membership.manage.basic','tenant.group.manage.basic','tenant.role.assign.basic',
 'tenant.role.catalog.manage','marking.clearance.manage','stix.object.members.manage']::text[]) ORDER BY 1) AS iam_permissions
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
SELECT session_user AS actor_role,user_id,organization_id,assigned_roles,effective_permissions,
 ARRAY(SELECT unnest(effective_permissions) INTERSECT SELECT unnest(ARRAY[
 'tenant.user.manage','tenant.membership.manage.basic','tenant.group.manage.basic','tenant.role.assign.basic',
 'tenant.role.catalog.manage','marking.clearance.manage','stix.object.members.manage']::text[]) ORDER BY 1) AS iam_permissions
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
SELECT session_user AS actor_role,user_id,organization_id,assigned_roles,effective_permissions,
 ARRAY(SELECT unnest(effective_permissions) INTERSECT SELECT unnest(ARRAY[
 'tenant.user.manage','tenant.membership.manage.basic','tenant.group.manage.basic','tenant.role.assign.basic',
 'tenant.role.catalog.manage','marking.clearance.manage','stix.object.members.manage']::text[]) ORDER BY 1) AS iam_permissions
FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
\echo 'I116 - stage 9/10 cleanup and MITRE gate (no renewal)'
SELECT (SELECT count(*) FROM cti.pipeline_read_grants_dev) AS pipeline_grant_rows,
 (SELECT count(*) FROM cti.v2_privileged_authorities) AS authority_rows,
 (SELECT count(*) FROM cti.v2_privileged_requests) AS privileged_requests,
 (SELECT count(*) FROM pg_database WHERE datname ~ '^cti10gov_test_[0-9a-f]{16}$') AS stage10_clone_names;
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo 'STAGE 11 IAM ACCESS PREFLIGHT COMPLETE - READ ONLY; NOT ACCEPTANCE'
