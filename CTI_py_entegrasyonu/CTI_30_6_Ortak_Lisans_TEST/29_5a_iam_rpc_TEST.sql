-- 29.5A: rollback-only, direct low-privilege roles for existing active members.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_grant_marking_clearance(bigint,bigint,text,timestamp with time zone,text,uuid)') IS NULL THEN
  RAISE EXCEPTION 'Test DB / 29.1-29.4 required';
 END IF;
 IF EXISTS(SELECT 1 FROM cti.permissions WHERE code='tenant.role.assign.basic') OR EXISTS(SELECT 1 FROM cti.roles WHERE name='CTI v2 IAM Manager') THEN RAISE EXCEPTION 'Existing IAM authority; inspect'; END IF;
END $guard$;
INSERT INTO cti.permissions(code,description) VALUES('tenant.role.assign.basic','Manage direct Viewer and Analyst roles for existing members in assigned organization');
INSERT INTO cti.roles(name,description) VALUES('CTI v2 IAM Manager','Explicit delegated basic role management, no implicit STIX or admin authority');
INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 IAM Manager' AND p.code='tenant.role.assign.basic';
CREATE ROLE cti_v2_iam_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_iam_rpc_owner;
GRANT SELECT ON cti.roles,cti.permissions,cti.role_permissions,cti.v2_org_memberships,cti.v2_org_user_roles TO cti_v2_iam_rpc_owner;
GRANT INSERT(user_id,organization_id,role_id),DELETE ON cti.v2_org_user_roles TO cti_v2_iam_rpc_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_iam_rpc_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_iam_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint),cti.v2_has_permission(bigint,bigint,text) TO cti_v2_iam_rpc_owner;
DO $pol$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['roles','permissions','role_permissions','v2_org_memberships','v2_org_user_roles'] LOOP
  EXECUTE format('CREATE POLICY v2_iam_rpc_read ON cti.%I FOR SELECT TO cti_v2_iam_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_iam_rpc_insert ON cti.v2_org_user_roles FOR INSERT TO cti_v2_iam_rpc_owner WITH CHECK (role_id IN (SELECT id FROM cti.roles WHERE name IN ('CTI v2 Viewer','CTI v2 Analyst')));
CREATE POLICY v2_iam_rpc_delete ON cti.v2_org_user_roles FOR DELETE TO cti_v2_iam_rpc_owner USING (role_id IN (SELECT id FROM cti.roles WHERE name IN ('CTI v2 Viewer','CTI v2 Analyst')));
CREATE POLICY v2_iam_rpc_audit ON cti.audit_logs FOR INSERT TO cti_v2_iam_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('iam.role.grant','iam.role.revoke'));
-- Only direct basic roles. Never modifies role definitions, group roles or membership.
CREATE FUNCTION cti.v2_grant_basic_role(p_org bigint,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_role bigint; v_codes text[]; v_expected text[];
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_role IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR cti.v2_has_permission(v_actor,p_org,'tenant.role.assign.basic') IS DISTINCT FROM TRUE
 OR cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 CASE p_role WHEN 'CTI v2 Viewer' THEN v_expected:=ARRAY['stix.object.read'];
 WHEN 'CTI v2 Analyst' THEN v_expected:=ARRAY['source.document.read','stix.object.read','taxii.collection.read'];
 ELSE RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END CASE;
 SELECT id INTO v_role FROM cti.roles WHERE name=p_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 SELECT array_agg(p.code ORDER BY p.code COLLATE "C") INTO v_codes FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=v_role;
 IF v_codes IS DISTINCT FROM v_expected THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(p_user,p_org,v_role) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.role.grant','user',p_user::text,'success',p_request,jsonb_build_object('role',p_role,'role_id',v_role,'reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_grant_basic_role(bigint,bigint,text,text,uuid) OWNER TO cti_v2_iam_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_grant_basic_role(bigint,bigint,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_grant_basic_role(bigint,bigint,text,text,uuid) TO cti_tenant_reader;
CREATE FUNCTION cti.v2_revoke_basic_role(p_org bigint,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_role bigint;
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_role IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR p_role NOT IN ('CTI v2 Viewer','CTI v2 Analyst')
 OR cti.v2_has_permission(v_actor,p_org,'tenant.role.assign.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 SELECT id INTO v_role FROM cti.roles WHERE name=p_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 DELETE FROM cti.v2_org_user_roles WHERE user_id=p_user AND organization_id=p_org AND role_id=v_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.role.revoke','user',p_user::text,'success',p_request,jsonb_build_object('role',p_role,'role_id',v_role,'reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_revoke_basic_role(bigint,bigint,text,text,uuid) OWNER TO cti_v2_iam_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_revoke_basic_role(bigint,bigint,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_revoke_basic_role(bigint,bigint,text,text,uuid) TO cti_tenant_reader;
