-- Aşama 14: application read foundation, REHEARSAL ONLY.
-- Run through cti14_app_foundation.py, never standalone against main or dev.
-- Caller owns the transaction; no COMMIT here.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_vt' OR current_setting('port') <> '55433'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 OR current_setting('transaction_isolation') <> 'read committed'
 OR current_setting('transaction_read_only') <> 'off'
 OR replace(current_setting('data_directory'),chr(92),'/') NOT LIKE '%/ELS_CTI_stage14_rehearsal/80c8d1a405b4d64f/cluster'
 THEN RAISE EXCEPTION 'Wrong retained rehearsal target'; END IF;
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend') THEN RAISE EXCEPTION 'Other DB sessions present'; END IF;
 IF (SELECT count(*) FROM cti.roles)<>8 OR (SELECT count(*) FROM cti.role_permissions)<>16 OR (SELECT count(*) FROM cti.permissions)<>19
 OR EXISTS(SELECT 1 FROM cti.users) OR EXISTS(SELECT 1 FROM cti.v2_db_actor_bindings)
 OR EXISTS(SELECT 1 FROM cti.v2_org_memberships) OR EXISTS(SELECT 1 FROM cti.v2_org_user_roles)
 OR EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests)
 OR EXISTS(SELECT 1 FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE p.code='audit.read')
 THEN RAISE EXCEPTION 'Unexpected IAM baseline'; END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relname IN ('users','v2_org_memberships','v2_groups','v2_group_users','v2_group_roles','roles','role_permissions','v2_org_user_roles','v2_marking_clearances','object_access_policies','v2_object_restrictions','v2_authorized_members','audit_logs') AND c.relrowsecurity AND c.relforcerowsecurity)<>13 THEN RAISE EXCEPTION 'Required RLS missing'; END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('cti_iam_summary_owner_app','cti_governance_read_owner_app','cti_audit_read_owner_app')) THEN RAISE EXCEPTION 'App owner already exists'; END IF;
 IF (SELECT prosrc FROM pg_proc WHERE oid='cti.v2_privileged_expected(text)'::regprocedure) IS DISTINCT FROM $expected$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage'] END
$expected$ THEN RAISE EXCEPTION 'Existing privileged role definition changed'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
END $guard$;

CREATE FUNCTION cti.v2_auth_self_profile_app() RETURNS TABLE(user_id bigint, organization_id bigint, email text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' AS $fn$
 SELECT u.id,u.organization_id,lower(btrim(u.email))::text
 FROM cti.users u
 WHERE u.id=cti.v2_actor_id() AND u.is_active IS TRUE AND u.v2_offboarded IS FALSE
 AND cti.v2_has_membership(u.id,u.organization_id)
$fn$;
ALTER FUNCTION cti.v2_auth_self_profile_app() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_auth_self_profile_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_profile_app() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.oid='cti.v2_auth_self_profile_app()'::regprocedure AND a.grantee NOT IN ('cti_security_function_owner'::regrole::oid,'cti_tenant_reader'::regrole::oid)) THEN RAISE EXCEPTION 'Unexpected ACL'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid='cti.v2_auth_self_profile_app()'::regprocedure AND prosecdef AND proowner='cti_security_function_owner'::regrole AND proconfig=ARRAY['search_path=pg_catalog, cti, pg_temp']) THEN RAISE EXCEPTION 'Unsafe function'; END IF;
END $acl$;

CREATE FUNCTION cti.v2_auth_self_access_app()
RETURNS TABLE(user_id bigint, organization_id bigint, email text,
 organization_name text, assigned_roles text[], effective_permissions text[])
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp'
AS $fn$
 SELECT sp.user_id, sp.organization_id, sp.email, o.name,
 ARRAY(
   SELECT DISTINCT r.name FROM cti.roles r
   WHERE NOT r.v2_custom_retired
     AND (r.v2_custom_org IS NULL OR r.v2_custom_org=sp.organization_id)
     AND (EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur
       WHERE ur.user_id=sp.user_id AND ur.organization_id=sp.organization_id AND ur.role_id=r.id)
       OR EXISTS(SELECT 1 FROM cti.v2_group_users gu
         JOIN cti.v2_groups g ON g.id=gu.group_id AND g.organization_id=gu.organization_id AND g.enabled
         JOIN cti.v2_group_roles gr ON gr.group_id=g.id
         WHERE gu.user_id=sp.user_id AND gu.organization_id=sp.organization_id AND gr.role_id=r.id))
   ORDER BY r.name
 ),
 ARRAY(
   SELECT DISTINCT p.code FROM cti.permissions p
   WHERE cti.v2_has_permission(sp.user_id,sp.organization_id,p.code) IS TRUE
   ORDER BY p.code
 )
 FROM cti.v2_auth_self_profile_app() sp
 JOIN cti.organizations o ON o.id=sp.organization_id AND o.is_active
 WHERE current_setting('transaction_isolation')='read committed'
   AND sp.user_id=cti.v2_actor_id()
$fn$;
ALTER FUNCTION cti.v2_auth_self_access_app() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_auth_self_access_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_app() TO cti_tenant_reader;
DO $acl$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid='cti.v2_auth_self_access_app()'::regprocedure
  AND prosecdef AND provolatile='s' AND pronargs=0 AND proowner='cti_security_function_owner'::regrole
  AND proconfig=ARRAY['search_path=pg_catalog, cti, pg_temp'])
 OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
  WHERE p.oid='cti.v2_auth_self_access_app()'::regprocedure
    AND a.grantee NOT IN ('cti_security_function_owner'::regrole::oid,'cti_tenant_reader'::regrole::oid))
 OR NOT has_function_privilege('cti_tenant_reader','cti.v2_auth_self_access_app()','EXECUTE') THEN
  RAISE EXCEPTION 'Unexpected function security'; END IF;
 IF EXISTS(SELECT 1 FROM cti.v2_auth_self_access_app()) THEN RAISE EXCEPTION 'Unbound administrator received profile'; END IF;
END $acl$;

DO $new$ BEGIN
 IF to_regprocedure('cti.sharing_governance_summary_app()') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_governance_read_owner_app') THEN RAISE EXCEPTION 'Already installed; do not rerun'; END IF;
 IF to_regprocedure('cti.v2_auth_self_access_app()') IS NULL THEN RAISE EXCEPTION 'Missing self access'; END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relname IN ('object_access_policies','organization_object_grants','taxii_collections','collection_permissions','taxii_release_decisions') AND c.relrowsecurity AND c.relforcerowsecurity)<>5 THEN RAISE EXCEPTION 'Required RLS missing'; END IF;
END $new$;
CREATE ROLE cti_governance_read_owner_app NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_governance_read_owner_app;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_app() TO cti_governance_read_owner_app;
GRANT SELECT (version_id,owner_organization_id,visibility,redistribution_allowed,embargo_until) ON cti.object_access_policies TO cti_governance_read_owner_app;
CREATE POLICY sharing_summary_read_app ON cti.object_access_policies FOR SELECT TO cti_governance_read_owner_app USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE ('stix.object.share' = ANY(a.effective_permissions)) OR ('taxii.export.approve' = ANY(a.effective_permissions))));
GRANT SELECT (version_id,can_read,can_redistribute,granted_at,expires_at) ON cti.organization_object_grants TO cti_governance_read_owner_app;
CREATE POLICY sharing_summary_read_app ON cti.organization_object_grants FOR SELECT TO cti_governance_read_owner_app USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=organization_object_grants.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'stix.object.share' = ANY(a.effective_permissions))));
GRANT SELECT (id,owner_organization_id) ON cti.taxii_collections TO cti_governance_read_owner_app;
CREATE POLICY sharing_summary_read_app ON cti.taxii_collections FOR SELECT TO cti_governance_read_owner_app USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE ('stix.object.share' = ANY(a.effective_permissions)) OR ('taxii.export.approve' = ANY(a.effective_permissions))));
GRANT SELECT (collection_id) ON cti.collection_permissions TO cti_governance_read_owner_app;
CREATE POLICY sharing_summary_read_app ON cti.collection_permissions FOR SELECT TO cti_governance_read_owner_app USING (EXISTS (SELECT 1 FROM cti.taxii_collections c WHERE c.id=collection_permissions.collection_id AND c.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'stix.object.share' = ANY(a.effective_permissions))));
GRANT SELECT (id,collection_id,version_id,decision,approved_at,expires_at) ON cti.taxii_release_decisions TO cti_governance_read_owner_app;
CREATE POLICY sharing_summary_read_app ON cti.taxii_release_decisions FOR SELECT TO cti_governance_read_owner_app USING (EXISTS (SELECT 1 FROM cti.taxii_collections c JOIN cti.object_access_policies p ON p.owner_organization_id=c.owner_organization_id WHERE c.id=taxii_release_decisions.collection_id AND p.version_id=taxii_release_decisions.version_id AND c.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'taxii.export.approve' = ANY(a.effective_permissions))));
CREATE FUNCTION cti.sharing_governance_summary_app() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on'
AS $fn$
DECLARE org bigint; perms text[]; s jsonb; a jsonb;
BEGIN
 SELECT x.organization_id,x.effective_permissions INTO org,perms FROM cti.v2_auth_self_access_app() x;
 IF NOT FOUND OR org IS NULL OR perms IS NULL THEN RETURN NULL; END IF;
 IF NOT ('stix.object.share'=ANY(perms) OR 'taxii.export.approve'=ANY(perms)) THEN RETURN NULL; END IF;
 IF NOT (row_security_active('cti.object_access_policies'::regclass) AND row_security_active('cti.organization_object_grants'::regclass) AND row_security_active('cti.taxii_collections'::regclass) AND row_security_active('cti.collection_permissions'::regclass) AND row_security_active('cti.taxii_release_decisions'::regclass)) THEN RAISE EXCEPTION 'Governance RLS required'; END IF;
 IF 'stix.object.share'=ANY(perms) THEN
  SELECT jsonb_build_object('policies',count(p.version_id),'private',count(p.version_id) FILTER(WHERE p.visibility='private'),
  'organization',count(p.version_id) FILTER(WHERE p.visibility='organization'),'shared',count(p.version_id) FILTER(WHERE p.visibility='shared'),
  'public',count(p.version_id) FILTER(WHERE p.visibility='public'),'redistribution_allowed',count(p.version_id) FILTER(WHERE p.redistribution_allowed),
  'embargoed',count(p.version_id) FILTER(WHERE p.embargo_until>statement_timestamp())) INTO s
  FROM cti.object_access_policies p WHERE p.owner_organization_id=org;
  s:=s || (SELECT jsonb_build_object('object_grants',count(g.version_id),'read_grants_in_window',count(g.version_id) FILTER(WHERE g.can_read AND g.granted_at<=statement_timestamp() AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())), 'redistribution_grants_in_window',count(g.version_id) FILTER(WHERE g.can_redistribute AND g.granted_at<=statement_timestamp() AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp()))) FROM cti.organization_object_grants g JOIN cti.object_access_policies p ON p.version_id=g.version_id WHERE p.owner_organization_id=org);
  s:=s || (SELECT jsonb_build_object('collection_permissions',count(cp.collection_id)) FROM cti.collection_permissions cp JOIN cti.taxii_collections c ON c.id=cp.collection_id WHERE c.owner_organization_id=org);
 END IF;
 IF 'taxii.export.approve'=ANY(perms) THEN
  SELECT jsonb_build_object('decisions',count(d.id),'pending',count(d.id) FILTER(WHERE d.decision='pending'),'approved',count(d.id) FILTER(WHERE d.decision='approved'),'denied',count(d.id) FILTER(WHERE d.decision='denied'),'revoked',count(d.id) FILTER(WHERE d.decision='revoked'),'approved_in_window',count(d.id) FILTER(WHERE d.decision='approved' AND d.approved_at<=statement_timestamp() AND d.expires_at>statement_timestamp())) INTO a
  FROM cti.taxii_release_decisions d JOIN cti.taxii_collections c ON c.id=d.collection_id JOIN cti.object_access_policies p ON p.version_id=d.version_id WHERE c.owner_organization_id=org AND p.owner_organization_id=org;
 END IF;
 RETURN jsonb_build_object('organization_id',org,'sharing',s,'approvals',a);
END $fn$;
ALTER FUNCTION cti.sharing_governance_summary_app() OWNER TO cti_governance_read_owner_app;
REVOKE ALL ON FUNCTION cti.sharing_governance_summary_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.sharing_governance_summary_app() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_governance_read_owner_app'::regrole OR member='cti_governance_read_owner_app'::regrole) THEN RAISE EXCEPTION 'Unexpected owner membership'; END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) acl WHERE p.oid='cti.sharing_governance_summary_app()'::regprocedure AND acl.grantee NOT IN ('cti_governance_read_owner_app'::regrole::oid,'cti_tenant_reader'::regrole::oid)) THEN RAISE EXCEPTION 'Unexpected function ACL'; END IF;
 IF cti.sharing_governance_summary_app() IS NOT NULL THEN RAISE EXCEPTION 'Unbound administrator received summary'; END IF;
END $acl$;

CREATE ROLE cti_iam_summary_owner_app NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_iam_summary_owner_app;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_app(),cti.v2_has_membership(bigint,bigint) TO cti_iam_summary_owner_app;
GRANT SELECT (id,organization_id,is_active,v2_offboarded) ON cti.users TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.users FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.membership.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (user_id,organization_id) ON cti.v2_org_memberships TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_org_memberships FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.membership.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (id,organization_id,enabled) ON cti.v2_groups TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_groups FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions)));
GRANT SELECT (group_id,organization_id) ON cti.v2_group_users TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_group_users FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions)) AND EXISTS (SELECT 1 FROM cti.v2_groups g WHERE g.id=v2_group_users.group_id AND g.organization_id=v2_group_users.organization_id));
GRANT SELECT (group_id,role_id) ON cti.v2_group_roles TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_group_roles FOR SELECT TO cti_iam_summary_owner_app USING (EXISTS (SELECT 1 FROM cti.v2_groups g WHERE g.id=v2_group_roles.group_id AND g.organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.group.manage.basic'=ANY(a.effective_permissions))));
GRANT SELECT (id,v2_custom_org,v2_custom_retired) ON cti.roles TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.roles FOR SELECT TO cti_iam_summary_owner_app USING (EXISTS (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions)) AND (v2_custom_org IS NULL OR v2_custom_org IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions))));
GRANT SELECT (role_id,permission_id) ON cti.role_permissions TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.role_permissions FOR SELECT TO cti_iam_summary_owner_app USING (EXISTS (SELECT 1 FROM cti.roles r WHERE r.id=role_permissions.role_id AND EXISTS (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.role.catalog.manage'=ANY(a.effective_permissions))));
GRANT SELECT (organization_id,v2_privileged_request_id) ON cti.v2_org_user_roles TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_org_user_roles FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'tenant.role.assign.basic'=ANY(a.effective_permissions)));
GRANT SELECT (organization_id,expires_at) ON cti.v2_marking_clearances TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_marking_clearances FOR SELECT TO cti_iam_summary_owner_app USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'marking.clearance.manage'=ANY(a.effective_permissions)));
GRANT SELECT (version_id,owner_organization_id) ON cti.object_access_policies TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.object_access_policies FOR SELECT TO cti_iam_summary_owner_app USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions)));
GRANT SELECT (version_id,enabled) ON cti.v2_object_restrictions TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_object_restrictions FOR SELECT TO cti_iam_summary_owner_app USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v2_object_restrictions.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions))));
GRANT SELECT (version_id) ON cti.v2_authorized_members TO cti_iam_summary_owner_app;
CREATE POLICY iam_summary_read_app ON cti.v2_authorized_members FOR SELECT TO cti_iam_summary_owner_app USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v2_authorized_members.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'stix.object.members.manage'=ANY(a.effective_permissions))));
CREATE FUNCTION cti.iam_summary_app() RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS $fn$
DECLARE org bigint; perms text[]; uid bigint; membership jsonb; groups jsonb; catalog jsonb; assignments jsonb; clearances jsonb; restrictions jsonb;
BEGIN
 SELECT a.organization_id,a.effective_permissions,a.user_id INTO org,perms,uid FROM cti.v2_auth_self_access_app() a;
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
ALTER FUNCTION cti.iam_summary_app() OWNER TO cti_iam_summary_owner_app;
REVOKE ALL ON FUNCTION cti.iam_summary_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.iam_summary_app() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_iam_summary_owner_app' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit)) OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_iam_summary_owner_app'::regrole OR member='cti_iam_summary_owner_app'::regrole) THEN RAISE EXCEPTION 'Unsafe summary role'; END IF;
 IF cti.iam_summary_app() IS NOT NULL THEN RAISE EXCEPTION 'Unbound actor received summary'; END IF;
END $acl$;

CREATE OR REPLACE FUNCTION cti.v2_privileged_expected(p_name text) RETURNS text[]
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'cti', 'pg_temp'
    AS $$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage']
 WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read'] END
$$;

INSERT INTO cti.roles(name,description) VALUES ('CTI v2 Audit Reader','Governed read-only audit metadata; approval required');
INSERT INTO cti.role_permissions(role_id,permission_id)
 SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 Audit Reader' AND p.code='audit.read';
CREATE ROLE cti_audit_read_owner_app NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_audit_read_owner_app;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_app() TO cti_audit_read_owner_app;
GRANT SELECT (id,organization_id,actor_kind,event_status,occurred_at,action) ON cti.audit_logs TO cti_audit_read_owner_app;
CREATE POLICY audit_summary_read_app ON cti.audit_logs FOR SELECT TO cti_audit_read_owner_app
 USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_app() a WHERE 'audit.read'=ANY(a.effective_permissions)));
CREATE FUNCTION cti.audit_summary_app() RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on'
 AS $fn$
 DECLARE org bigint; totals jsonb; recent jsonb;
 BEGIN
 SELECT a.organization_id INTO org FROM cti.v2_auth_self_access_app() a WHERE 'audit.read'=ANY(a.effective_permissions);
 IF NOT FOUND OR org IS NULL THEN RETURN NULL; END IF;
 IF row_security_active('cti.audit_logs'::regclass) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Audit RLS required'; END IF;
 SELECT jsonb_build_object('total',count(*),'success',count(*) FILTER(WHERE event_status='success'),'failure',count(*) FILTER(WHERE event_status='failure'),'denied',count(*) FILTER(WHERE event_status='denied'),'unknown',count(*) FILTER(WHERE event_status='unknown')) INTO totals FROM cti.audit_logs WHERE organization_id=org;
 SELECT coalesce(jsonb_agg(jsonb_build_object('occurred_at',to_char(x.occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'actor_kind',x.actor_kind,'event_status',x.event_status,'action',CASE WHEN x.action IN ('iam.privileged.request','iam.privileged.approve','iam.privileged.revoke','iam.role.grant','iam.role.revoke','iam.membership.add','iam.membership.remove','stix.object.share','stix.object.share.revoke','taxii.export.approve','taxii.export.revoke','marking.clearance.grant','marking.clearance.revoke') THEN x.action ELSE 'other' END) ORDER BY x.occurred_at DESC,x.id DESC),'[]'::jsonb) INTO recent
 FROM (SELECT id,occurred_at,actor_kind,event_status,action FROM cti.audit_logs WHERE organization_id=org ORDER BY occurred_at DESC,id DESC LIMIT 100) x;
 RETURN jsonb_build_object('organization_id',org,'counts',totals,'recent',recent);
 END $fn$;
ALTER FUNCTION cti.audit_summary_app() OWNER TO cti_audit_read_owner_app;
REVOKE ALL ON FUNCTION cti.audit_summary_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.audit_summary_app() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF cti.audit_summary_app() IS NOT NULL OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_audit_read_owner_app'::regrole OR member='cti_audit_read_owner_app'::regrole) OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_audit_read_owner_app' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit)) THEN RAISE EXCEPTION 'Unsafe audit reader'; END IF;
 IF (SELECT cti.v2_privileged_codes(id) FROM cti.roles WHERE name='CTI v2 Audit Reader') IS DISTINCT FROM ARRAY['audit.read']::text[] THEN RAISE EXCEPTION 'Wrong audit role'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['metadata','actor_ref','actor_user_id','target_id','request_id','retention_until']) x(col) WHERE has_column_privilege('cti_audit_read_owner_app','cti.audit_logs',x.col,'SELECT')) OR has_table_privilege('cti_audit_read_owner_app','cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege('cti_audit_read_owner_app','cti.audit_logs','INSERT,UPDATE') THEN RAISE EXCEPTION 'Excess audit owner ACL'; END IF;
END $acl$;
