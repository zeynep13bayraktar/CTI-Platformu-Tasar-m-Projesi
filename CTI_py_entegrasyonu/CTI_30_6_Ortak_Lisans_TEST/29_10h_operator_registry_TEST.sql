-- TEST ONLY: platform account-lifecycle operator registry. No production identities provisioned.
DO $guard$ BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR to_regclass('cti.v2_root_transition_events') IS NULL OR NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='cti.user_roles'::regclass AND tgname='v2_legacy_assignment_closed') THEN
 RAISE EXCEPTION 'Isolated 29.10G required'; END IF;
END $guard$;
CREATE TABLE cti.v2_operator_authorizations (
 id uuid PRIMARY KEY,
 db_role name NOT NULL, role_oid oid NOT NULL,
 valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 issued_by name NOT NULL, evidence_a uuid NOT NULL UNIQUE, evidence_b uuid NOT NULL UNIQUE,
 reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 4000),
 revoked_at timestamptz, revoked_by name, revoke_evidence uuid UNIQUE, revoke_evidence_b uuid UNIQUE, revoke_reason text,
 CHECK(evidence_a<>evidence_b),
 CHECK(isfinite(valid_from) AND isfinite(valid_until) AND valid_until>valid_from AND valid_until<=valid_from+interval '24 hours'),
 CHECK((revoked_at IS NULL AND revoked_by IS NULL AND revoke_evidence IS NULL AND revoke_evidence_b IS NULL AND revoke_reason IS NULL) OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revoke_evidence IS NOT NULL AND revoke_evidence_b IS NOT NULL AND revoke_evidence<>revoke_evidence_b AND revoke_reason IS NOT NULL AND length(btrim(revoke_reason)) BETWEEN 1 AND 4000 AND revoked_at>=valid_from))
);
CREATE UNIQUE INDEX v2_operator_one_unrevoked ON cti.v2_operator_authorizations(role_oid) WHERE revoked_at IS NULL;
ALTER TABLE cti.v2_operator_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_operator_authorizations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_operator_authorizations FROM PUBLIC,cti_tenant_reader,cti_v2_lifecycle_operator;
GRANT SELECT ON cti.v2_operator_authorizations TO cti_v2_lifecycle_owner;
CREATE POLICY v2_operator_registry_read ON cti.v2_operator_authorizations FOR SELECT TO cti_v2_lifecycle_owner USING(true);
-- The role must be dedicated: no superuser/admin/replication flags, no other inherited role memberships.
CREATE FUNCTION cti.v2_operator_role_eligible(p_role oid) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(SELECT 1 FROM pg_roles r WHERE r.oid=p_role
 AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication)
 AND r.rolname<>'cti_v2_lifecycle_operator'
 AND pg_has_role(r.oid,'cti_v2_lifecycle_operator'::regrole,'MEMBER')
 AND NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.oid<>r.oid AND p.rolname<>'cti_v2_lifecycle_operator' AND pg_has_role(r.oid,p.oid,'MEMBER')))
$fn$;
ALTER FUNCTION cti.v2_operator_role_eligible(oid) OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_operator_role_eligible(oid) FROM PUBLIC;
CREATE FUNCTION cti.v2_require_lifecycle_operator() RETURNS uuid
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_id uuid; t timestamptz:=clock_timestamp();
BEGIN
 SELECT a.id INTO v_id FROM cti.v2_operator_authorizations a JOIN pg_roles r ON r.oid=a.role_oid AND r.rolname=a.db_role
 WHERE a.db_role=SESSION_USER AND a.revoked_at IS NULL AND a.valid_from<=t AND a.valid_until>t AND cti.v2_operator_role_eligible(r.oid);
 IF v_id IS NULL THEN RAISE EXCEPTION 'Active dedicated operator authorization required' USING ERRCODE='42501'; END IF;
 RETURN v_id;
END $fn$;
ALTER FUNCTION cti.v2_require_lifecycle_operator() OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_require_lifecycle_operator() FROM PUBLIC;
CREATE OR REPLACE FUNCTION cti.v2_create_account(p_org bigint,p_email text,p_subject text,p_reason text,p_request uuid) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_id bigint; v_operator_authorization uuid;
BEGIN
 IF NOT pg_has_role(SESSION_USER,'cti_v2_lifecycle_operator','MEMBER') OR p_request IS NULL OR nullif(btrim(p_email),'') IS NULL OR nullif(btrim(p_subject),'') IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Account create denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
 v_operator_authorization:=cti.v2_require_lifecycle_operator();
 IF NOT EXISTS(SELECT 1 FROM cti.organizations WHERE id=p_org AND is_active) THEN RAISE EXCEPTION 'Account create denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.users(organization_id,email,auth_subject,is_active) VALUES(p_org,p_email,p_subject,true) RETURNING id INTO v_id;
 INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(v_id,p_org);
 INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) VALUES(p_org,'service','iam.account.create','user',v_id::text,'success',p_request,jsonb_build_object('operator_db_role',SESSION_USER,'operator_authorization_id',v_operator_authorization,'reason',p_reason));
 RETURN v_id;
END $fn$;
CREATE OR REPLACE FUNCTION cti.v2_manage_account(p_user bigint,p_action text,p_reason text,p_request uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_home bigint; v_active boolean; v_off boolean; v_operator_authorization uuid;
BEGIN
 IF NOT pg_has_role(SESSION_USER,'cti_v2_lifecycle_operator','MEMBER') OR p_request IS NULL OR p_action IS NULL OR p_action NOT IN ('suspend','resume','offboard','reactivate') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
 v_operator_authorization:=cti.v2_require_lifecycle_operator();
 SELECT organization_id,is_active,v2_offboarded INTO v_home,v_active,v_off FROM cti.users WHERE id=p_user FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 IF p_action='suspend' AND v_active AND NOT v_off THEN
  UPDATE cti.users SET is_active=false WHERE id=p_user;
 ELSIF p_action='resume' AND NOT v_active AND NOT v_off AND EXISTS(SELECT 1 FROM cti.organizations WHERE id=v_home AND is_active) THEN
  UPDATE cti.users SET is_active=true WHERE id=p_user;
 ELSIF p_action='offboard' AND NOT v_off THEN
  UPDATE cti.users SET is_active=false,v2_offboarded=true WHERE id=p_user;
  UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE user_id=p_user AND enabled;
  DELETE FROM cti.v2_authorized_members WHERE member_kind='user' AND member_id=p_user;
  DELETE FROM cti.v2_org_memberships WHERE user_id=p_user;
  DELETE FROM cti.user_roles WHERE user_id=p_user;
  UPDATE cti.taxii_release_decisions SET decision='revoked' WHERE approved_by_user_id=p_user AND decision='approved';
 ELSIF p_action='reactivate' AND NOT v_active AND v_off AND EXISTS(SELECT 1 FROM cti.organizations WHERE id=v_home AND is_active) THEN
  -- No old role, marking, AM, group or identity binding is restored.
  INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(p_user,v_home);
  UPDATE cti.users SET is_active=true,v2_offboarded=false WHERE id=p_user;
 ELSE RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) VALUES(v_home,'service','iam.account.'||p_action,'user',p_user::text,'success',p_request,jsonb_build_object('operator_db_role',SESSION_USER,'operator_authorization_id',v_operator_authorization,'reason',p_reason,'previous_active',v_active,'previous_offboarded',v_off));
END $fn$;
