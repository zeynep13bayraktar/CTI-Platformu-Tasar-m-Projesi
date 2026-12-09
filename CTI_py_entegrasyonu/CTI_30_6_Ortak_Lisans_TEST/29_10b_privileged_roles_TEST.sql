-- Disposable cluster only. Existing untracked direct roles are retained for regression compatibility; NOT a production migration.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regprocedure('cti.v2_manage_custom_role(bigint,bigint,text,text,text[],uuid,text,uuid)') IS NULL THEN RAISE EXCEPTION 'Isolated 29.9C required'; END IF;
END $guard$;
CREATE ROLE cti_v2_privileged_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_privileged_rpc_owner;
CREATE TABLE cti.v2_privileged_authorities (
 user_id bigint NOT NULL, organization_id bigint NOT NULL,
 can_request boolean NOT NULL DEFAULT false, can_approve boolean NOT NULL DEFAULT false, can_revoke boolean NOT NULL DEFAULT false,
 PRIMARY KEY(user_id,organization_id), FOREIGN KEY(user_id,organization_id) REFERENCES cti.v2_org_memberships(user_id,organization_id) ON DELETE CASCADE,
 CHECK(can_request OR can_approve OR can_revoke)
);
CREATE TABLE cti.v2_privileged_requests (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), organization_id bigint NOT NULL REFERENCES cti.organizations(id),
 target_user bigint NOT NULL REFERENCES cti.users(id), role_id bigint NOT NULL REFERENCES cti.roles(id),
 requested_by bigint NOT NULL REFERENCES cti.users(id), approved_by bigint REFERENCES cti.users(id),
 role_codes text[] NOT NULL, reason text NOT NULL, created_at timestamptz NOT NULL, request_until timestamptz NOT NULL, grant_until timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','revoked','invalidated')),
 approved_at timestamptz, ended_at timestamptz, end_reason text,
 CHECK(target_user<>requested_by AND (approved_by IS NULL OR (approved_by<>requested_by AND approved_by<>target_user))),
 CHECK(request_until>created_at AND grant_until>created_at), CHECK(status<>'approved' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
CREATE INDEX v2_privileged_req_scope ON cti.v2_privileged_requests(organization_id,target_user,role_id,status);
CREATE INDEX v2_privileged_req_requester ON cti.v2_privileged_requests(requested_by,organization_id,status);
CREATE INDEX v2_privileged_req_role ON cti.v2_privileged_requests(role_id,status);
ALTER TABLE cti.v2_org_user_roles ADD COLUMN v2_privileged_request_id uuid REFERENCES cti.v2_privileged_requests(id);
CREATE UNIQUE INDEX v2_privileged_assignment_one ON cti.v2_org_user_roles(v2_privileged_request_id) WHERE v2_privileged_request_id IS NOT NULL;
ALTER TABLE cti.v2_privileged_authorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_privileged_authorities FORCE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_privileged_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_privileged_requests FORCE ROW LEVEL SECURITY;
GRANT SELECT ON cti.v2_privileged_authorities,cti.v2_privileged_requests,cti.roles,cti.permissions,cti.role_permissions,cti.v2_org_user_roles TO cti_v2_privileged_rpc_owner;
GRANT INSERT,UPDATE(status,approved_by,approved_at,ended_at,end_reason) ON cti.v2_privileged_requests TO cti_v2_privileged_rpc_owner;
GRANT INSERT(user_id,organization_id,role_id,v2_privileged_request_id),DELETE ON cti.v2_org_user_roles TO cti_v2_privileged_rpc_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_privileged_rpc_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_privileged_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint),cti.v2_lifecycle_maintenance_gate() TO cti_v2_privileged_rpc_owner;
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['v2_privileged_authorities','v2_privileged_requests','roles','permissions','role_permissions','v2_org_user_roles'] LOOP
 EXECUTE format('CREATE POLICY v2_privileged_read ON cti.%I FOR SELECT TO cti_v2_privileged_rpc_owner USING (true)',t); END LOOP;
END $pol$;
CREATE POLICY v2_privileged_create ON cti.v2_privileged_requests FOR INSERT TO cti_v2_privileged_rpc_owner WITH CHECK(status='pending');
CREATE POLICY v2_privileged_update ON cti.v2_privileged_requests FOR UPDATE TO cti_v2_privileged_rpc_owner USING(true) WITH CHECK(true);
CREATE POLICY v2_privileged_assign ON cti.v2_org_user_roles FOR INSERT TO cti_v2_privileged_rpc_owner WITH CHECK(EXISTS(SELECT 1 FROM cti.v2_privileged_requests q WHERE q.id=v2_privileged_request_id AND q.status='approved' AND q.organization_id=v2_org_user_roles.organization_id AND q.target_user=v2_org_user_roles.user_id AND q.role_id=v2_org_user_roles.role_id));
CREATE POLICY v2_privileged_remove ON cti.v2_org_user_roles FOR DELETE TO cti_v2_privileged_rpc_owner USING(v2_privileged_request_id IS NOT NULL);
CREATE POLICY v2_privileged_audit ON cti.audit_logs FOR INSERT TO cti_v2_privileged_rpc_owner WITH CHECK(actor_kind='user' AND event_status='success' AND action IN ('iam.privileged.request','iam.privileged.approve','iam.privileged.revoke'));
GRANT SELECT ON cti.v2_privileged_requests TO cti_security_function_owner;
CREATE POLICY v2_privileged_security_read ON cti.v2_privileged_requests FOR SELECT TO cti_security_function_owner USING(true);
-- Exact immutable allowlist of system role permission sets, never custom or legacy roles.
CREATE FUNCTION cti.v2_privileged_expected(p_name text) RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage'] END
$fn$;
CREATE FUNCTION cti.v2_privileged_codes(p_role bigint) RETURNS text[] LANGUAGE sql STABLE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT array_agg(p.code ORDER BY p.code COLLATE "C") FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=p_role
$fn$;
ALTER FUNCTION cti.v2_privileged_expected(text) OWNER TO cti_v2_privileged_rpc_owner;
ALTER FUNCTION cti.v2_privileged_codes(bigint) OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_privileged_expected(text),cti.v2_privileged_codes(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_privileged_expected(text),cti.v2_privileged_codes(bigint) TO cti_security_function_owner;
CREATE FUNCTION cti.v2_privileged_actor_allowed(p_actor bigint,p_org bigint,p_action text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(SELECT 1 FROM cti.v2_privileged_authorities a WHERE a.user_id=p_actor AND a.organization_id=p_org AND CASE p_action WHEN 'request' THEN a.can_request WHEN 'approve' THEN a.can_approve WHEN 'revoke' THEN a.can_revoke ELSE false END)
$fn$;
ALTER FUNCTION cti.v2_privileged_actor_allowed(bigint,bigint,text) OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_privileged_actor_allowed(bigint,bigint,text) FROM PUBLIC;
CREATE FUNCTION cti.v2_request_privileged_role(p_org bigint,p_user bigint,p_role bigint,p_until timestamptz,p_reason text,p_request uuid) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; t timestamptz; expected text[]; qid uuid;
BEGIN
 PERFORM cti.v2_lifecycle_maintenance_gate();
 a:=cti.v2_actor_id(); t:=clock_timestamp();
 SELECT cti.v2_privileged_expected(name) INTO expected FROM cti.roles WHERE id=p_role AND v2_custom_org IS NULL AND NOT v2_custom_retired;
 IF a IS NULL OR p_user IS NULL OR a=p_user OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR p_until IS NULL OR p_until<=t OR p_until>t+interval '30 days' OR expected IS NULL OR cti.v2_privileged_codes(p_role) IS DISTINCT FROM expected OR cti.v2_privileged_actor_allowed(a,p_org,'request') IS DISTINCT FROM TRUE OR cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Privileged request denied' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM cti.v2_privileged_requests q WHERE q.organization_id=p_org AND q.target_user=p_user AND q.role_id=p_role AND q.status='pending' AND q.request_until>t AND q.grant_until>t) THEN RAISE EXCEPTION 'Privileged request denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_privileged_requests(organization_id,target_user,role_id,requested_by,role_codes,reason,created_at,request_until,grant_until) VALUES(p_org,p_user,p_role,a,expected,p_reason,t,least(t+interval '15 minutes',p_until),p_until) RETURNING id INTO qid;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,p_org,'iam.privileged.request','privileged_request',qid::text,'success',p_request,jsonb_build_object('target_user',p_user,'role_id',p_role,'grant_until',p_until,'reason',p_reason));
 RETURN qid;
END $fn$;
CREATE FUNCTION cti.v2_decide_privileged_role(p_id uuid,p_action text,p_reason text,p_request uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; q cti.v2_privileged_requests%ROWTYPE; t timestamptz; expected text[];
BEGIN
 PERFORM cti.v2_lifecycle_maintenance_gate();
 a:=cti.v2_actor_id(); t:=clock_timestamp();
 SELECT * INTO q FROM cti.v2_privileged_requests WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR a IS NULL OR p_request IS NULL OR p_action IS NULL OR p_action NOT IN ('approve','revoke') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR cti.v2_privileged_actor_allowed(a,q.organization_id,p_action) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Privileged decision denied' USING ERRCODE='42501'; END IF;
 IF p_action='approve' THEN
  SELECT cti.v2_privileged_expected(name) INTO expected FROM cti.roles WHERE id=q.role_id AND v2_custom_org IS NULL AND NOT v2_custom_retired;
  IF q.status<>'pending' OR a IN (q.requested_by,q.target_user) OR q.request_until<=t OR q.grant_until<=t OR expected IS NULL OR q.role_codes IS DISTINCT FROM expected OR cti.v2_privileged_codes(q.role_id) IS DISTINCT FROM expected OR cti.v2_privileged_actor_allowed(q.requested_by,q.organization_id,'request') IS DISTINCT FROM TRUE OR cti.v2_has_membership(q.target_user,q.organization_id) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Privileged approval denied' USING ERRCODE='42501'; END IF;
  -- Remove only an expired/invalid tracked assignment. Never adopt an untracked baseline assignment.
  DELETE FROM cti.v2_org_user_roles ur WHERE ur.user_id=q.target_user AND ur.organization_id=q.organization_id AND ur.role_id=q.role_id AND EXISTS(SELECT 1 FROM cti.v2_privileged_requests old WHERE old.id=ur.v2_privileged_request_id AND (old.status<>'approved' OR old.grant_until<=t));
  IF EXISTS(SELECT 1 FROM cti.v2_org_user_roles WHERE user_id=q.target_user AND organization_id=q.organization_id AND role_id=q.role_id) THEN RAISE EXCEPTION 'Privileged assignment already exists' USING ERRCODE='42501'; END IF;
  UPDATE cti.v2_privileged_requests SET status='approved',approved_by=a,approved_at=t WHERE id=p_id;
  INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id,v2_privileged_request_id) VALUES(q.target_user,q.organization_id,q.role_id,p_id);
 ELSE
  IF q.status NOT IN ('pending','approved','invalidated') THEN RAISE EXCEPTION 'Privileged revocation denied' USING ERRCODE='42501'; END IF;
  DELETE FROM cti.v2_org_user_roles WHERE v2_privileged_request_id=p_id;
  UPDATE cti.v2_privileged_requests SET status='revoked',ended_at=t,end_reason=p_reason WHERE id=p_id;
 END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,q.organization_id,'iam.privileged.'||p_action,'privileged_request',p_id::text,'success',p_request,jsonb_build_object('target_user',q.target_user,'role_id',q.role_id,'reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_request_privileged_role(bigint,bigint,bigint,timestamptz,text,uuid) OWNER TO cti_v2_privileged_rpc_owner;
ALTER FUNCTION cti.v2_decide_privileged_role(uuid,text,text,uuid) OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_request_privileged_role(bigint,bigint,bigint,timestamptz,text,uuid),cti.v2_decide_privileged_role(uuid,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_request_privileged_role(bigint,bigint,bigint,timestamptz,text,uuid),cti.v2_decide_privileged_role(uuid,text,text,uuid) TO cti_tenant_reader;
-- Guard group/legacy paths and prevent a tracked ID from being moved to another assignment.
CREATE FUNCTION cti.v2_privileged_assignment_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE n text; q cti.v2_privileged_requests%ROWTYPE;
BEGIN
 SELECT name INTO n FROM cti.roles WHERE id=NEW.role_id;
 IF TG_TABLE_NAME<>'v2_org_user_roles' THEN
  IF cti.v2_privileged_expected(n) IS NOT NULL THEN RAISE EXCEPTION 'Privileged role requires direct assignment' USING ERRCODE='42501'; END IF;
 ELSE
  IF TG_OP='UPDATE' THEN
   IF OLD.v2_privileged_request_id IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'Tracked assignment immutable' USING ERRCODE='42501'; END IF;
  END IF;
  IF NEW.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(n) IS NOT NULL AND SESSION_USER <> 'postgres' THEN RAISE EXCEPTION 'Privileged assignment requires approved request' USING ERRCODE='42501'; END IF;
  IF NEW.v2_privileged_request_id IS NOT NULL THEN
   SELECT * INTO q FROM cti.v2_privileged_requests WHERE id=NEW.v2_privileged_request_id;
   IF NOT FOUND OR q.status<>'approved' OR q.grant_until<=statement_timestamp() OR q.organization_id IS DISTINCT FROM NEW.organization_id OR q.target_user IS DISTINCT FROM NEW.user_id OR q.role_id IS DISTINCT FROM NEW.role_id OR cti.v2_privileged_expected(n) IS NULL THEN RAISE EXCEPTION 'Privileged assignment binding denied' USING ERRCODE='42501'; END IF;
  END IF;
 END IF;
 RETURN NEW;
END $fn$;
ALTER FUNCTION cti.v2_privileged_assignment_guard() OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_privileged_assignment_guard() FROM PUBLIC;
CREATE TRIGGER v2_privileged_path BEFORE INSERT OR UPDATE ON cti.v2_org_user_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_assignment_guard();
CREATE TRIGGER v2_privileged_path BEFORE INSERT OR UPDATE ON cti.v2_group_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_assignment_guard();
CREATE TRIGGER v2_privileged_path BEFORE INSERT OR UPDATE ON cti.user_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_assignment_guard();
-- Irreversibly invalidate pending review on relevant identity/membership/authority changes and
-- both pending and active decisions on permission catalog changes. Active target suspension itself
-- preserves approved grants, consistent with 29.9B; offboarding deletes the assignment by cascade.
CREATE FUNCTION cti.v2_privileged_invalidate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE u bigint; o bigint; r bigint; r2 bigint;
BEGIN
 IF TG_TABLE_NAME='users' THEN
  IF NEW.is_active IS NOT DISTINCT FROM OLD.is_active AND NEW.v2_offboarded IS NOT DISTINCT FROM OLD.v2_offboarded AND NEW.auth_subject IS NOT DISTINCT FROM OLD.auth_subject AND NEW.organization_id IS NOT DISTINCT FROM OLD.organization_id THEN RETURN NULL; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='identity changed' WHERE (status='pending' AND (target_user=OLD.id OR requested_by=OLD.id)) OR (status='approved' AND target_user=OLD.id AND (NEW.v2_offboarded OR NEW.auth_subject IS DISTINCT FROM OLD.auth_subject OR NEW.organization_id IS DISTINCT FROM OLD.organization_id));
 ELSIF TG_TABLE_NAME IN ('v2_org_memberships','v2_privileged_authorities','v2_db_actor_bindings') THEN
  IF TG_OP='UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN RETURN NULL; END IF;
  IF TG_OP='INSERT' THEN u:=NEW.user_id; ELSE u:=OLD.user_id; END IF;
  IF TG_TABLE_NAME<>'v2_db_actor_bindings' THEN IF TG_OP='INSERT' THEN o:=NEW.organization_id; ELSE o:=OLD.organization_id; END IF; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='membership or authority changed' WHERE (o IS NULL OR organization_id=o) AND ((status='pending' AND (target_user=u OR requested_by=u)) OR (TG_TABLE_NAME='v2_org_memberships' AND status='approved' AND target_user=u));
 ELSIF TG_TABLE_NAME='role_permissions' THEN
  IF TG_OP<>'INSERT' THEN r:=OLD.role_id; END IF; IF TG_OP<>'DELETE' THEN r2:=NEW.role_id; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='role permissions changed' WHERE status IN ('pending','approved') AND role_id IN (r,r2);
 ELSIF TG_TABLE_NAME='roles' THEN
  IF NEW.name IS NOT DISTINCT FROM OLD.name THEN RETURN NULL; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='role identity changed' WHERE status IN ('pending','approved') AND role_id=OLD.id;
 ELSIF TG_TABLE_NAME='permissions' THEN
  IF NEW.code IS NOT DISTINCT FROM OLD.code THEN RETURN NULL; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='permission code changed' WHERE status IN ('pending','approved') AND role_id IN (SELECT role_id FROM cti.role_permissions WHERE permission_id=OLD.id);
 ELSIF TG_TABLE_NAME='organizations' THEN
  IF NEW.is_active IS NOT DISTINCT FROM OLD.is_active THEN RETURN NULL; END IF;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='organization state changed' WHERE organization_id=OLD.id AND status IN ('pending','approved');
 END IF;
 RETURN NULL;
END $fn$;
ALTER FUNCTION cti.v2_privileged_invalidate() OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_privileged_invalidate() FROM PUBLIC;
CREATE TRIGGER v2_privileged_review AFTER UPDATE OF is_active,v2_offboarded,auth_subject,organization_id ON cti.users FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_org_memberships FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_privileged_authorities FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_db_actor_bindings FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER INSERT OR UPDATE OR DELETE ON cti.role_permissions FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER UPDATE OF name ON cti.roles FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER UPDATE OF code ON cti.permissions FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
CREATE TRIGGER v2_privileged_review AFTER UPDATE OF is_active ON cti.organizations FOR EACH ROW EXECUTE FUNCTION cti.v2_privileged_invalidate();
-- Guard effective permissions even if expired rows have not been cleaned. Untracked test baseline remains a release blocker.
CREATE OR REPLACE FUNCTION cti.v2_has_permission(p_actor bigint,p_org bigint,p_code text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(
 SELECT 1 FROM cti.permissions p JOIN cti.role_permissions rp ON rp.permission_id=p.id JOIN cti.roles r ON r.id=rp.role_id
 WHERE p.code=p_code AND (r.v2_custom_org IS NULL OR (r.v2_custom_org=p_org AND NOT r.v2_custom_retired AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read')))
 AND (cti.v2_privileged_expected(r.name) IS NULL OR cti.v2_privileged_codes(r.id)=cti.v2_privileged_expected(r.name))
 AND (EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur WHERE ur.user_id=p_actor AND ur.organization_id=p_org AND ur.role_id=r.id AND (ur.v2_privileged_request_id IS NULL OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests q WHERE q.id=ur.v2_privileged_request_id AND q.status='approved' AND q.grant_until>statement_timestamp() AND q.target_user=ur.user_id AND q.organization_id=ur.organization_id AND q.role_id=ur.role_id AND q.role_codes=cti.v2_privileged_expected(r.name))))
 OR (cti.v2_privileged_expected(r.name) IS NULL AND EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled AND g.organization_id=gu.organization_id JOIN cti.v2_group_roles gr ON gr.group_id=g.id WHERE gu.user_id=p_actor AND gu.organization_id=p_org AND gr.role_id=r.id))))
$fn$;

CREATE FUNCTION cti.v2_review_privileged_request(p_id uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); q cti.v2_privileged_requests%ROWTYPE;
BEGIN
 SELECT * INTO q FROM cti.v2_privileged_requests WHERE id=p_id;
 IF NOT FOUND OR a IS NULL OR NOT (cti.v2_privileged_actor_allowed(a,q.organization_id,'request') OR cti.v2_privileged_actor_allowed(a,q.organization_id,'approve') OR cti.v2_privileged_actor_allowed(a,q.organization_id,'revoke')) THEN RAISE EXCEPTION 'Privileged review denied' USING ERRCODE='42501'; END IF;
 RETURN to_jsonb(q);
END $fn$;
ALTER FUNCTION cti.v2_review_privileged_request(uuid) OWNER TO cti_v2_privileged_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_review_privileged_request(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_review_privileged_request(uuid) TO cti_tenant_reader;
