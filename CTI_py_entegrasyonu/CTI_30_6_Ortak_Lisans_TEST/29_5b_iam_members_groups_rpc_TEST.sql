-- Rollback-only candidate. Secondary membership and basic groups; no privileged delegation.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_grant_basic_role(bigint,bigint,text,text,uuid)') IS NULL THEN
  RAISE EXCEPTION 'Test DB / 29.1-29.5A required';
 END IF;
END $guard$;
INSERT INTO cti.permissions(code,description) VALUES
 ('tenant.membership.manage.basic','Manage secondary membership of existing users'),
 ('tenant.group.manage.basic','Manage basic groups excluding restricted AM groups');
INSERT INTO cti.roles(name,description) VALUES
 ('CTI v2 Membership Manager','Delegated secondary membership management'),
 ('CTI v2 Group Manager','Delegated basic group management');
INSERT INTO cti.role_permissions(role_id,permission_id)
 SELECT r.id,p.id FROM cti.roles r JOIN cti.permissions p ON
 (r.name='CTI v2 Membership Manager' AND p.code='tenant.membership.manage.basic') OR
 (r.name='CTI v2 Group Manager' AND p.code='tenant.group.manage.basic');
CREATE ROLE cti_v2_iam_group_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_iam_group_rpc_owner;
GRANT SELECT(id,organization_id,is_active) ON cti.users TO cti_v2_iam_group_rpc_owner;
GRANT SELECT ON cti.organizations,cti.roles,cti.permissions,cti.role_permissions,cti.v2_org_memberships,cti.v2_org_user_roles,cti.v2_groups,cti.v2_group_users,cti.v2_group_roles,cti.v2_authorized_members TO cti_v2_iam_group_rpc_owner;
GRANT INSERT(user_id,organization_id,expires_at),DELETE ON cti.v2_org_memberships TO cti_v2_iam_group_rpc_owner;
GRANT INSERT(organization_id,name) ON cti.v2_groups TO cti_v2_iam_group_rpc_owner;
GRANT INSERT(group_id,organization_id,user_id),DELETE ON cti.v2_group_users TO cti_v2_iam_group_rpc_owner;
GRANT INSERT(group_id,role_id),DELETE ON cti.v2_group_roles TO cti_v2_iam_group_rpc_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_iam_group_rpc_owner;
GRANT USAGE ON SEQUENCE cti.v2_groups_id_seq,cti.audit_logs_id_seq TO cti_v2_iam_group_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint),cti.v2_has_permission(bigint,bigint,text) TO cti_v2_iam_group_rpc_owner;
DO $pol$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['users','organizations','roles','permissions','role_permissions','v2_org_memberships','v2_org_user_roles','v2_groups','v2_group_users','v2_group_roles','v2_authorized_members'] LOOP
  EXECUTE format('CREATE POLICY v2_iam_group_internal_read ON cti.%I FOR SELECT TO cti_v2_iam_group_rpc_owner USING (true)',t);
 END LOOP;
 FOREACH t IN ARRAY ARRAY['v2_org_memberships','v2_groups','v2_group_users','v2_group_roles'] LOOP
  EXECUTE format('CREATE POLICY v2_iam_group_insert ON cti.%I FOR INSERT TO cti_v2_iam_group_rpc_owner WITH CHECK (true)',t);
 END LOOP;
 FOREACH t IN ARRAY ARRAY['v2_org_memberships','v2_group_users','v2_group_roles'] LOOP
  EXECUTE format('CREATE POLICY v2_iam_group_delete ON cti.%I FOR DELETE TO cti_v2_iam_group_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_iam_group_audit ON cti.audit_logs FOR INSERT TO cti_v2_iam_group_rpc_owner WITH CHECK(actor_kind='user' AND event_status='success' AND action IN ('iam.membership.add','iam.membership.remove','iam.group.create','iam.group.add_user','iam.group.remove_user','iam.group.grant_role','iam.group.revoke_role'));
-- Private helper: exact permission allowlist, not only role name.
CREATE FUNCTION cti.v2_is_basic_role(p_id bigint) RETURNS boolean LANGUAGE sql STABLE
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT coalesce((SELECT CASE r.name
 WHEN 'CTI v2 Viewer' THEN (SELECT array_agg(p.code ORDER BY p.code COLLATE "C") FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id)=ARRAY['stix.object.read']
 WHEN 'CTI v2 Analyst' THEN (SELECT array_agg(p.code ORDER BY p.code COLLATE "C") FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id)=ARRAY['source.document.read','stix.object.read','taxii.collection.read']
 ELSE false END FROM cti.roles r WHERE r.id=p_id),false)
$fn$;
ALTER FUNCTION cti.v2_is_basic_role(bigint) OWNER TO cti_v2_iam_group_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_is_basic_role(bigint) FROM PUBLIC;
-- New secondary memberships have no automatic roles. Removal cascades current child rows.
CREATE FUNCTION cti.v2_manage_secondary_membership(p_org bigint,p_user bigint,p_action text,p_expires timestamptz,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_home bigint; v_old jsonb;
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_request IS NULL
 OR p_action IS NULL OR p_action NOT IN ('add','remove') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 -- Serialize 29.5B operations per transaction (other migrations not yet coordinated).
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(2905002::bigint);
 IF cti.v2_has_permission(v_actor,p_org,'tenant.membership.manage.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 SELECT organization_id INTO v_home FROM cti.users WHERE id=p_user;
 IF NOT FOUND OR v_home=p_org THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 IF p_action='add' THEN
  IF NOT EXISTS(SELECT 1 FROM cti.users u JOIN cti.organizations o ON o.id=u.organization_id WHERE u.id=p_user AND u.is_active AND o.is_active)
  OR cti.v2_has_membership(p_user,v_home) IS DISTINCT FROM TRUE
  OR (p_expires IS NOT NULL AND (NOT isfinite(p_expires) OR p_expires<=clock_timestamp()))
  OR EXISTS(SELECT 1 FROM cti.v2_org_memberships WHERE user_id=p_user AND organization_id=p_org)
  THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
  INSERT INTO cti.v2_org_memberships(user_id,organization_id,expires_at) VALUES(p_user,p_org,p_expires) ON CONFLICT DO NOTHING;
 ELSE
  IF p_expires IS NOT NULL OR EXISTS(SELECT 1 FROM cti.v2_org_user_roles r WHERE r.user_id=p_user AND r.organization_id=p_org AND NOT cti.v2_is_basic_role(r.role_id))
  OR EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_group_roles gr ON gr.group_id=gu.group_id WHERE gu.user_id=p_user AND gu.organization_id=p_org AND NOT cti.v2_is_basic_role(gr.role_id)) THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
  SELECT to_jsonb(m) INTO v_old FROM cti.v2_org_memberships m WHERE user_id=p_user AND organization_id=p_org;
  DELETE FROM cti.v2_org_memberships WHERE user_id=p_user AND organization_id=p_org;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.membership.'||p_action,'user',p_user::text,'success',p_request,jsonb_build_object('reason',p_reason,'expires_at',p_expires,'previous',v_old));
END $fn$;
-- Create empty basic group; no implicit role or membership.
CREATE FUNCTION cti.v2_create_basic_group(p_org bigint,p_name text,p_reason text,p_request uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_gid bigint;
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR nullif(btrim(p_name),'') IS NULL OR length(p_name)>128 THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(2905002::bigint);
 IF cti.v2_has_permission(v_actor,p_org,'tenant.group.manage.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_groups(organization_id,name) VALUES(p_org,btrim(p_name)) ON CONFLICT DO NOTHING RETURNING id INTO v_gid;
 IF NOT FOUND THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.group.create','group',v_gid::text,'success',p_request,jsonb_build_object('reason',p_reason,'name',btrim(p_name)));
 RETURN v_gid;
END $fn$;
-- Existing AM-bound groups and groups with privileged/drifted roles are out of scope.
CREATE FUNCTION cti.v2_manage_basic_group(p_org bigint,p_group bigint,p_action text,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_rid bigint;
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_group IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR p_action IS NULL OR p_action NOT IN ('add_user','remove_user','grant_role','revoke_role') THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(2905002::bigint);
 IF cti.v2_has_permission(v_actor,p_org,'tenant.group.manage.basic') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.v2_groups WHERE id=p_group AND organization_id=p_org AND enabled)
 OR EXISTS(SELECT 1 FROM cti.v2_authorized_members WHERE member_kind='group' AND member_id=p_group)
 OR EXISTS(SELECT 1 FROM cti.v2_group_roles WHERE group_id=p_group AND NOT cti.v2_is_basic_role(role_id)) THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 IF p_action IN ('add_user','remove_user') THEN
  IF p_user IS NULL OR p_role IS NOT NULL OR p_user=v_actor THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  IF p_action='add_user' THEN
   IF cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
   INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(p_group,p_org,p_user) ON CONFLICT DO NOTHING;
  ELSE
   DELETE FROM cti.v2_group_users WHERE group_id=p_group AND organization_id=p_org AND user_id=p_user;
  END IF;
 ELSE
  IF p_user IS NOT NULL OR p_role IS NULL THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  SELECT id INTO v_rid FROM cti.roles WHERE name=p_role;
  IF NOT FOUND OR cti.v2_is_basic_role(v_rid) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  IF p_action='grant_role' THEN
   IF EXISTS(SELECT 1 FROM cti.v2_group_users WHERE group_id=p_group AND user_id=v_actor) THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
   INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(p_group,v_rid) ON CONFLICT DO NOTHING;
  ELSE
   DELETE FROM cti.v2_group_roles WHERE group_id=p_group AND role_id=v_rid;
  END IF;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.group.'||p_action,'group',p_group::text,'success',p_request,jsonb_build_object('reason',p_reason,'user_id',p_user,'role',p_role,'role_id',v_rid));
END $fn$;
ALTER FUNCTION cti.v2_manage_secondary_membership(bigint,bigint,text,timestamptz,text,uuid) OWNER TO cti_v2_iam_group_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_manage_secondary_membership(bigint,bigint,text,timestamptz,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_manage_secondary_membership(bigint,bigint,text,timestamptz,text,uuid) TO cti_tenant_reader;
ALTER FUNCTION cti.v2_create_basic_group(bigint,text,text,uuid) OWNER TO cti_v2_iam_group_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_create_basic_group(bigint,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_create_basic_group(bigint,text,text,uuid) TO cti_tenant_reader;
ALTER FUNCTION cti.v2_manage_basic_group(bigint,bigint,text,bigint,text,text,uuid) OWNER TO cti_v2_iam_group_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_manage_basic_group(bigint,bigint,text,bigint,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_manage_basic_group(bigint,bigint,text,bigint,text,text,uuid) TO cti_tenant_reader;
