\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 11 - IAM SUMMARY DEV - PRECOMMIT TESTS'
\if :{?install_iam_summary}
\else
\set install_iam_summary false
\endif
\if :install_iam_summary
\else
\quit
\endif
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL statement_timeout='60s';
SET LOCAL lock_timeout='3s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong test environment'; END IF;
 IF to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL OR to_regprocedure('cti.iam_summary_dev()') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_iam_summary_owner_dev') THEN RAISE EXCEPTION 'Missing dependency or already installed'; END IF;
 IF (SELECT count(*) FROM cti.users)<>3 OR (SELECT count(*) FROM cti.organizations)<>2 OR (SELECT count(*) FROM cti.v2_org_memberships)<>3 OR (SELECT count(*) FROM cti.v2_org_user_roles)<>3 OR (SELECT count(*) FROM cti.roles)<>8 OR (SELECT count(*) FROM cti.permissions)<>19 OR EXISTS(SELECT 1 FROM cti.v2_groups) OR EXISTS(SELECT 1 FROM cti.v2_marking_clearances) OR EXISTS(SELECT 1 FROM cti.v2_object_restrictions) OR EXISTS(SELECT 1 FROM cti.v2_authorized_members) OR EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests) OR EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) OR (SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1)<>31796 OR (SELECT count(*) FROM cti.object_access_policies)<>31796 THEN RAISE EXCEPTION 'Baseline changed; inspect, do not overwrite'; END IF;
END $guard$;
DO $rls$ BEGIN IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relname IN ('users','v2_org_memberships','v2_groups','v2_group_users','v2_group_roles','roles','role_permissions','v2_org_user_roles','v2_marking_clearances','object_access_policies','v2_object_restrictions','v2_authorized_members') AND c.relrowsecurity AND c.relforcerowsecurity)<>12 THEN RAISE EXCEPTION 'RLS required'; END IF; END $rls$;
SELECT md5(jsonb_build_array((SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.users t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_org_memberships t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_groups t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_group_users t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_group_roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.role_permissions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_org_user_roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_marking_clearances t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.object_access_policies t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_object_restrictions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authorized_members t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.permissions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.organizations t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_privileged_authorities t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_privileged_requests t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authority_custodians t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authority_proposals t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.pipeline_read_grants_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.pipeline_grant_events_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_mitre_review_gate_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_mitre_review_events_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.audit_logs t))::text) AS snapshot \gset before_
\echo 'K110 PASS - environment and baseline'
CREATE ROLE cti_iam_summary_owner_dev NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_iam_summary_owner_dev;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev(),cti.v2_has_membership(bigint,bigint) TO cti_iam_summary_owner_dev;
GRANT SELECT (id,organization_id,is_active,v2_offboarded) ON cti.users TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.users FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.membership.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (user_id,organization_id) ON cti.v2_org_memberships TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_org_memberships FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.membership.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (id,organization_id,enabled) ON cti.v2_groups TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_groups FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (group_id,organization_id) ON cti.v2_group_users TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_group_users FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions)) AND EXISTS (SELECT 1 FROM cti.v2_groups g WHERE g.id=v2_group_users.group_id AND g.organization_id=v2_group_users.organization_id));
GRANT SELECT (group_id,role_id) ON cti.v2_group_roles TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_group_roles FOR SELECT TO cti_iam_summary_owner_dev USING (EXISTS (SELECT 1 FROM cti.v2_groups g WHERE g.id=v2_group_roles.group_id AND g.organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions))));
GRANT SELECT (id,v2_custom_org,v2_custom_retired) ON cti.roles TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.roles FOR SELECT TO cti_iam_summary_owner_dev USING (EXISTS (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions)) AND (v2_custom_org IS NULL OR v2_custom_org IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions))));
GRANT SELECT (role_id,permission_id) ON cti.role_permissions TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.role_permissions FOR SELECT TO cti_iam_summary_owner_dev USING (EXISTS (SELECT 1 FROM cti.roles r WHERE r.id=role_permissions.role_id AND EXISTS (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions))));
GRANT SELECT (organization_id,v2_privileged_request_id) ON cti.v2_org_user_roles TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_org_user_roles FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'tenant.role.assign.basic'=ANY(a.effective_permissions)));
GRANT SELECT (organization_id,expires_at) ON cti.v2_marking_clearances TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_marking_clearances FOR SELECT TO cti_iam_summary_owner_dev USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'marking.clearance.manage'=ANY(a.effective_permissions)));
GRANT SELECT (version_id,owner_organization_id) ON cti.object_access_policies TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.object_access_policies FOR SELECT TO cti_iam_summary_owner_dev USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions)));
GRANT SELECT (version_id,enabled) ON cti.v2_object_restrictions TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_object_restrictions FOR SELECT TO cti_iam_summary_owner_dev USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v2_object_restrictions.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions))));
GRANT SELECT (version_id) ON cti.v2_authorized_members TO cti_iam_summary_owner_dev;
CREATE POLICY iam_summary_read_dev ON cti.v2_authorized_members FOR SELECT TO cti_iam_summary_owner_dev USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v2_authorized_members.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions))));
CREATE FUNCTION cti.iam_summary_dev() RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS $fn$
DECLARE org bigint; perms text[]; uid bigint; membership jsonb; groups jsonb; catalog jsonb; assignments jsonb; clearances jsonb; restrictions jsonb;
BEGIN
 SELECT a.organization_id,a.effective_permissions,a.user_id INTO org,perms,uid FROM cti.v2_auth_self_access_dev() a;
 IF NOT FOUND OR org IS NULL OR uid IS NULL OR perms IS NULL THEN RETURN NULL; END IF;
 IF NOT (perms && ARRAY['tenant.membership.manage.basic','tenant.group.manage.basic','tenant.role.catalog.manage','tenant.role.assign.basic','marking.clearance.manage','stix.object.members.manage']::text[]) THEN RETURN NULL; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.users','cti.v2_org_memberships','cti.v2_groups','cti.v2_group_users','cti.v2_group_roles','cti.roles','cti.role_permissions','cti.v2_org_user_roles','cti.v2_marking_clearances','cti.object_access_policies','cti.v2_object_restrictions','cti.v2_authorized_members']::regclass[]) t(tbl) WHERE row_security_active(t.tbl) IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'IAM summary RLS required'; END IF;
 IF 'tenant.membership.manage.basic'=ANY(perms) THEN SELECT jsonb_build_object('primary_accounts',(SELECT count(id) FROM cti.users WHERE organization_id=org),'active_primary_accounts',(SELECT count(id) FROM cti.users WHERE organization_id=org AND is_active AND NOT v2_offboarded),'memberships',(SELECT count(user_id) FROM cti.v2_org_memberships WHERE organization_id=org),'effective_memberships',(SELECT count(user_id) FROM cti.v2_org_memberships WHERE organization_id=org AND cti.v2_has_membership(user_id,org))) INTO membership; END IF;
 IF 'tenant.group.manage.basic'=ANY(perms) THEN SELECT jsonb_build_object('groups',(SELECT count(id) FROM cti.v2_groups WHERE organization_id=org),'enabled_groups',(SELECT count(id) FROM cti.v2_groups WHERE organization_id=org AND enabled),'group_memberships',(SELECT count(*) FROM cti.v2_group_users u JOIN cti.v2_groups g ON g.id=u.group_id AND g.organization_id=u.organization_id WHERE g.organization_id=org),'group_roles',(SELECT count(*) FROM cti.v2_group_roles r JOIN cti.v2_groups g ON g.id=r.group_id WHERE g.organization_id=org)) INTO groups; END IF;
 IF 'tenant.role.catalog.manage'=ANY(perms) THEN SELECT jsonb_build_object('built_in_roles',(SELECT count(id) FROM cti.roles WHERE v2_custom_org IS NULL),'active_custom_roles',(SELECT count(id) FROM cti.roles WHERE v2_custom_org=org AND NOT v2_custom_retired),'retired_custom_roles',(SELECT count(id) FROM cti.roles WHERE v2_custom_org=org AND v2_custom_retired),'permission_links',(SELECT count(*) FROM cti.role_permissions rp JOIN cti.roles r ON r.id=rp.role_id WHERE r.v2_custom_org IS NULL OR r.v2_custom_org=org)) INTO catalog; END IF;
 IF 'tenant.role.assign.basic'=ANY(perms) THEN SELECT jsonb_build_object('direct_assignments',count(*),'privileged_assignment_rows',count(*) FILTER(WHERE v2_privileged_request_id IS NOT NULL)) INTO assignments FROM cti.v2_org_user_roles WHERE organization_id=org; END IF;
 IF 'marking.clearance.manage'=ANY(perms) THEN SELECT jsonb_build_object('clearance_rows',count(*),'in_time_window',count(*) FILTER(WHERE expires_at IS NULL OR expires_at>statement_timestamp())) INTO clearances FROM cti.v2_marking_clearances WHERE organization_id=org; END IF;
 IF 'stix.object.members.manage'=ANY(perms) THEN SELECT jsonb_build_object('policies',(SELECT count(version_id) FROM cti.object_access_policies WHERE owner_organization_id=org),'enabled_restrictions',(SELECT count(*) FROM cti.v2_object_restrictions r JOIN cti.object_access_policies p ON p.version_id=r.version_id WHERE p.owner_organization_id=org AND r.enabled),'authorized_member_rows',(SELECT count(*) FROM cti.v2_authorized_members m JOIN cti.object_access_policies p ON p.version_id=m.version_id WHERE p.owner_organization_id=org)) INTO restrictions; END IF;
 RETURN jsonb_build_object('organization_id',org,'membership',membership,'groups',groups,'catalog',catalog,'assignments',assignments,'clearances',clearances,'restrictions',restrictions);
END $fn$;
ALTER FUNCTION cti.iam_summary_dev() OWNER TO cti_iam_summary_owner_dev;
REVOKE ALL ON FUNCTION cti.iam_summary_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.iam_summary_dev() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_iam_summary_owner_dev' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit)) OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_iam_summary_owner_dev'::regrole OR member='cti_iam_summary_owner_dev'::regrole) THEN RAISE EXCEPTION 'Unsafe summary role'; END IF;
 IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unbound actor received summary'; END IF;
END $acl$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.iam_summary_dev() IS NOT NULL OR EXISTS(SELECT 1 FROM unnest(ARRAY['cti.users','cti.v2_org_memberships','cti.v2_groups','cti.v2_group_users','cti.v2_group_roles','cti.roles','cti.role_permissions','cti.v2_org_user_roles','cti.v2_marking_clearances','cti.object_access_policies','cti.v2_object_restrictions','cti.v2_authorized_members']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected baseline access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.iam_summary_dev() IS NOT NULL OR EXISTS(SELECT 1 FROM unnest(ARRAY['cti.users','cti.v2_org_memberships','cti.v2_groups','cti.v2_group_users','cti.v2_group_roles','cti.roles','cti.role_permissions','cti.v2_org_user_roles','cti.v2_marking_clearances','cti.object_access_policies','cti.v2_object_restrictions','cti.v2_authorized_members']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected baseline access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.iam_summary_dev() IS NOT NULL OR EXISTS(SELECT 1 FROM unnest(ARRAY['cti.users','cti.v2_org_memberships','cti.v2_groups','cti.v2_group_users','cti.v2_group_roles','cti.roles','cti.role_permissions','cti.v2_org_user_roles','cti.v2_marking_clearances','cti.object_access_policies','cti.v2_object_restrictions','cti.v2_authorized_members']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected baseline access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K111 PASS - unbound and baseline actors denied, no direct table ACL'
SAVEPOINT rehearsal;
INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled,expires_at) VALUES (900000000442,1,true,clock_timestamp()+interval '1 hour');
INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES
 (1,1,true,false,false,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour'),
 (900000000442,1,false,true,true,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour');
INSERT INTO cti.v2_groups(id,organization_id,name,enabled) OVERRIDING SYSTEM VALUE VALUES
 (900000001101,1,'Stage11 own synthetic',true),(900000001102,900000000441,'Stage11 foreign synthetic A',true),(900000001103,900000000441,'Stage11 foreign synthetic B',false);
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 Membership Manager' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'membership' IS DISTINCT FROM '{"primary_accounts": 2, "active_primary_accounts": 2, "memberships": 3, "effective_memberships": 3}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','membership') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong membership summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K112 PASS - membership scoped counts, other sections denied, revoke effective'
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 Group Manager' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'groups' IS DISTINCT FROM '{"groups": 1, "enabled_groups": 1, "group_memberships": 0, "group_roles": 0}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','groups') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong groups summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K113 PASS - groups scoped counts, other sections denied, revoke effective'
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 Role Catalog Manager' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'catalog' IS DISTINCT FROM '{"built_in_roles": 8, "active_custom_roles": 0, "retired_custom_roles": 0, "permission_links": 16}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','catalog') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong catalog summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K114 PASS - catalog scoped counts, other sections denied, revoke effective'
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 IAM Manager' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'assignments' IS DISTINCT FROM '{"direct_assignments": 3, "privileged_assignment_rows": 1}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','assignments') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong assignments summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K115 PASS - assignments scoped counts, other sections denied, revoke effective'
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 Marking Manager' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'clearances' IS DISTINCT FROM '{"clearance_rows": 0, "in_time_window": 0}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','clearances') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong clearances summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K116 PASS - clearances scoped counts, other sections denied, revoke effective'
SELECT id AS target_role FROM cti.roles WHERE name='CTI v2 Org Administrator' AND v2_custom_org IS NULL \gset
SELECT set_config('cti11proof.role',:'target_role',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti11proof.role')::bigint,clock_timestamp()+interval '30 minutes','Stage11 isolated summary proof',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti11proof.request',:'request_id',true) IS NOT NULL AS setting_ok;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'approve','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE d jsonb:=cti.iam_summary_dev(); BEGIN
 IF d->'organization_id' IS DISTINCT FROM '1'::jsonb OR d->'restrictions' IS DISTINCT FROM '{"policies": 31796, "enabled_restrictions": 0, "authorized_member_rows": 0}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_each(d) x WHERE x.key NOT IN ('organization_id','restrictions') AND x.value IS DISTINCT FROM 'null'::jsonb) THEN RAISE EXCEPTION 'Wrong restrictions summary or section isolation'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Foreign actor received data'; END IF; END $t$;
SELECT cti.v2_decide_privileged_role(current_setting('cti11proof.request')::uuid,'revoke','Stage11 isolated summary proof',gen_random_uuid());
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF cti.iam_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Revoked summary still visible'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'K117 PASS - restrictions scoped counts, other sections denied, revoke effective'
ROLLBACK TO SAVEPOINT rehearsal;
RELEASE SAVEPOINT rehearsal;
SELECT md5(jsonb_build_array((SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.users t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_org_memberships t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_groups t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_group_users t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_group_roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.role_permissions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_org_user_roles t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_marking_clearances t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.object_access_policies t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_object_restrictions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authorized_members t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.permissions t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.organizations t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_privileged_authorities t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_privileged_requests t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authority_custodians t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_authority_proposals t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.pipeline_read_grants_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.pipeline_grant_events_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_mitre_review_gate_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.v2_mitre_review_events_dev t),(SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM cti.audit_logs t))::text) AS snapshot \gset after_
SELECT (:'before_snapshot'=:'after_snapshot') AS baseline_ok \gset
\if :baseline_ok
\echo 'K118 PASS - rehearsal data rolled back; checked tables unchanged'
\else
DO $t$ BEGIN RAISE EXCEPTION 'Baseline changed'; END $t$;
\endif
COMMIT;
\echo 'STAGE 11 IAM SUMMARY DEV INSTALLED - NO PRIVILEGED GRANTS; READ ONLY API SCOPE'
