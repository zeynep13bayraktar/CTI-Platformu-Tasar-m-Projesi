\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 10 - SHARING GOVERNANCE SCOPE - ADMIN DIAGNOSTIC ONLY'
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
\echo 'S100 - policy and approval ACL metadata'
SELECT r.role_name,c.relname,c.relrowsecurity AS rls_enabled,c.relforcerowsecurity AS rls_forced,
 has_table_privilege(r.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(r.role_name::name,c.oid,'SELECT') AS column_select,
 has_table_privilege(r.role_name::name,c.oid,'INSERT, UPDATE, DELETE') OR
 has_any_column_privilege(r.role_name::name,c.oid,'INSERT, UPDATE') AS write_privilege
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND c.relname IN ('object_access_policies','organization_object_grants','collection_permissions','marking_share_rules','taxii_release_decisions')
ORDER BY r.role_name,c.relname;
\echo 'S101 - policy inventory by owner; administrative only'
SELECT owner_organization_id,visibility,redistribution_allowed,count(*) AS policies,
 count(*) FILTER (WHERE embargo_until>statement_timestamp()) AS currently_embargoed
FROM cti.object_access_policies GROUP BY 1,2,3 ORDER BY 1,2,3;
SELECT count(*) AS organization_grants,
 count(*) FILTER (WHERE can_read AND (expires_at IS NULL OR expires_at>statement_timestamp())) AS recorded_read_grants_in_time_window,
 count(*) FILTER (WHERE can_redistribute AND (expires_at IS NULL OR expires_at>statement_timestamp())) AS recorded_redistribution_grants_in_time_window
FROM cti.organization_object_grants;
SELECT marking_kind,tlp_label,cross_org_allowed,count(*) AS rules FROM cti.marking_share_rules GROUP BY 1,2,3 ORDER BY 1,2,3;
\echo 'S102 - active membership permissions; admin counts, not actor session proof'
WITH members AS MATERIALIZED (
 SELECT m.user_id,m.organization_id FROM cti.v2_org_memberships m
 WHERE cti.v2_has_membership(m.user_id,m.organization_id)
), permissions AS (
 SELECT organization_id,user_id,
 cti.v2_has_permission(user_id,organization_id,'stix.object.share') AS can_share,
 cti.v2_has_permission(user_id,organization_id,'stix.object.members.manage') AS can_manage_members,
 cti.v2_has_permission(user_id,organization_id,'taxii.export.approve') AS can_approve_export,
 cti.v2_has_permission(user_id,organization_id,'taxii.collection.read') AS can_read_collection,
 cti.v2_has_permission(user_id,organization_id,'stix.object.export') AS can_export,
 cti.v2_has_permission(user_id,organization_id,'marking.clearance.manage') AS can_manage_marking
 FROM members
)
SELECT organization_id,count(*) AS active_members,
 count(*) FILTER (WHERE can_share) AS share_members,
 count(*) FILTER (WHERE can_manage_members) AS member_managers,
 count(*) FILTER (WHERE can_approve_export) AS release_approvers,
 count(*) FILTER (WHERE can_read_collection) AS collection_readers,
 count(*) FILTER (WHERE can_export) AS stix_export_members,
 count(*) FILTER (WHERE can_manage_marking) AS marking_managers
FROM permissions GROUP BY 1 ORDER BY 1;
\echo 'S103 - privileged governance readiness; no identities or reasons'
SELECT organization_id,count(*) AS authority_rows,
 count(*) FILTER (WHERE cti.v2_privileged_actor_allowed(user_id,organization_id,'request')) AS eligible_requesters,
 count(*) FILTER (WHERE cti.v2_privileged_actor_allowed(user_id,organization_id,'approve')) AS eligible_approvers,
 count(*) FILTER (WHERE cti.v2_privileged_actor_allowed(user_id,organization_id,'revoke')) AS eligible_revokers
FROM cti.v2_privileged_authorities GROUP BY 1 ORDER BY 1;
SELECT r.name AS role_name,q.status,count(*) AS requests,
 count(*) FILTER (WHERE q.status='approved' AND q.grant_until>statement_timestamp()) AS approved_in_time_window
FROM cti.v2_privileged_requests q JOIN cti.roles r ON r.id=q.role_id
GROUP BY 1,2 ORDER BY 1,2;
\echo 'S104 - public RPC execute metadata; not authorization'
SELECT r.role_name,p.proname,p.prosecdef AS security_definer,
 has_function_privilege(r.role_name::name,p.oid,'EXECUTE') AS can_execute
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) r(role_name)
WHERE n.nspname='cti' AND p.proname IN ('v2_grant_org_read','v2_revoke_org_grant','v2_publish_common','v2_approve_taxii_release','v2_revoke_taxii_release','v2_request_privileged_role','v2_decide_privileged_role')
ORDER BY r.role_name,p.proname;
ROLLBACK;
\echo 'STAGE 10 SHARING GOVERNANCE SCOPE COMPLETE - READ ONLY; NOT ACCEPTANCE'
