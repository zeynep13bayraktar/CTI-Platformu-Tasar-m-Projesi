-- TEST clone, rollback only. Explicitly delegated marking authority, never automatic Org Admin.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_replace_authorized_members(bigint,jsonb,text,uuid)') IS NULL THEN
  RAISE EXCEPTION 'Test DB / 29.1 + 29.2 + 29.3 required';
 END IF;
 IF EXISTS (SELECT 1 FROM cti.permissions WHERE code='marking.clearance.manage') OR EXISTS (SELECT 1 FROM cti.roles WHERE name='CTI v2 Marking Manager') THEN
  RAISE EXCEPTION 'Existing marking authority; inspect before migration';
 END IF;
END $guard$;
INSERT INTO cti.permissions(code,description) VALUES ('marking.clearance.manage','Manage reviewed internal marking clearances in assigned organization');
INSERT INTO cti.roles(name,description) VALUES ('CTI v2 Marking Manager','Explicit delegated internal marking clearance authority; no implicit STIX read');
INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 Marking Manager' AND p.code='marking.clearance.manage';
CREATE ROLE cti_v2_marking_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_marking_rpc_owner;
GRANT SELECT ON cti.v2_marking_clearances,cti.marking_share_rules TO cti_v2_marking_rpc_owner;
GRANT INSERT(user_id,organization_id,marking_ref,expires_at), UPDATE(expires_at), DELETE ON cti.v2_marking_clearances TO cti_v2_marking_rpc_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_marking_rpc_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_marking_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_permission(bigint,bigint,text) TO cti_v2_marking_rpc_owner;
CREATE POLICY v2_marking_rpc_clearance_read ON cti.v2_marking_clearances FOR SELECT TO cti_v2_marking_rpc_owner USING (true);
CREATE POLICY v2_marking_rpc_rule_read ON cti.marking_share_rules FOR SELECT TO cti_v2_marking_rpc_owner USING (true);
CREATE POLICY v2_marking_rpc_clearance_insert ON cti.v2_marking_clearances FOR INSERT TO cti_v2_marking_rpc_owner WITH CHECK (expires_at IS NOT NULL AND expires_at>clock_timestamp());
CREATE POLICY v2_marking_rpc_clearance_update ON cti.v2_marking_clearances FOR UPDATE TO cti_v2_marking_rpc_owner USING (true) WITH CHECK (expires_at IS NOT NULL AND expires_at>clock_timestamp());
CREATE POLICY v2_marking_rpc_clearance_delete ON cti.v2_marking_clearances FOR DELETE TO cti_v2_marking_rpc_owner USING (true);
CREATE POLICY v2_marking_rpc_audit ON cti.audit_logs FOR INSERT TO cti_v2_marking_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('marking.clearance.grant','marking.clearance.revoke'));

-- Only reviewed AMBER / AMBER+STRICT rules with cross-organization sharing disabled.
-- This grants a marking clearance, NOT access scope, STIX read RBAC, or export permission.
-- An authorized marking manager can delegate to another active user with read RBAC in the same organization.
CREATE FUNCTION cti.v2_grant_marking_clearance(p_org bigint,p_user bigint,p_marking text,p_expires timestamptz,p_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_now timestamptz:=clock_timestamp();
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_marking IS NULL OR p_request IS NULL
 OR p_expires IS NULL OR p_expires<=v_now OR p_expires>v_now+interval '30 days'
 OR nullif(btrim(p_evidence),'') IS NULL OR length(p_evidence)>4000
 OR cti.v2_has_permission(v_actor,p_org,'marking.clearance.manage') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(p_user,p_org,'stix.object.read') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.marking_share_rules WHERE marking_ref=p_marking AND marking_kind='tlp'
  AND tlp_label IN ('TLP:AMBER','TLP:AMBER+STRICT') AND cross_org_allowed IS FALSE
  AND reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL) THEN
  RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501';
 END IF;
 INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref,expires_at) VALUES(p_user,p_org,p_marking,p_expires)
 ON CONFLICT(user_id,organization_id,marking_ref) DO UPDATE SET expires_at=excluded.expires_at;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'marking.clearance.grant','user',p_user::text,'success',p_request,jsonb_build_object('marking_ref',p_marking,'expires_at',p_expires,'review_evidence',p_evidence));
END $fn$;
ALTER FUNCTION cti.v2_grant_marking_clearance(bigint,bigint,text,timestamptz,text,uuid) OWNER TO cti_v2_marking_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_grant_marking_clearance(bigint,bigint,text,timestamptz,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_grant_marking_clearance(bigint,bigint,text,timestamptz,text,uuid) TO cti_tenant_reader;

-- Revocation also works for disabled recipients, expired clearances, and obsolete rules.
CREATE FUNCTION cti.v2_revoke_marking_clearance(p_org bigint,p_user bigint,p_marking text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id();
BEGIN
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_marking IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR cti.v2_has_permission(v_actor,p_org,'marking.clearance.manage') IS DISTINCT FROM TRUE THEN
  RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501';
 END IF;
 DELETE FROM cti.v2_marking_clearances WHERE user_id=p_user AND organization_id=p_org AND marking_ref=p_marking;
 IF NOT FOUND THEN RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'marking.clearance.revoke','user',p_user::text,'success',p_request,jsonb_build_object('marking_ref',p_marking,'reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_revoke_marking_clearance(bigint,bigint,text,text,uuid) OWNER TO cti_v2_marking_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_revoke_marking_clearance(bigint,bigint,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_revoke_marking_clearance(bigint,bigint,text,text,uuid) TO cti_tenant_reader;
