-- Candidate only, after 29.10D in the verified disposable cluster.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='cti' AND table_name='v2_privileged_authorities' AND column_name='valid_until') THEN
 RAISE EXCEPTION 'Isolated 29.10D required'; END IF;
END $guard$;
CREATE ROLE cti_v2_authority_governance_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_authority_governance_owner;
-- Root custodians are NOT provisioned by this migration. Initial fixture is synthetic only.
CREATE TABLE cti.v2_authority_custodians (
 user_id bigint NOT NULL, organization_id bigint NOT NULL,
 duty text NOT NULL CHECK(duty IN ('request','approve')),
 valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 PRIMARY KEY(user_id,organization_id),
 FOREIGN KEY(user_id,organization_id) REFERENCES cti.v2_org_memberships(user_id,organization_id) ON DELETE CASCADE,
 CHECK(isfinite(valid_from) AND isfinite(valid_until) AND valid_until>valid_from AND valid_until<=valid_from+interval '90 days'));
CREATE TABLE cti.v2_authority_proposals (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), organization_id bigint NOT NULL REFERENCES cti.organizations(id),
 target_user bigint NOT NULL REFERENCES cti.users(id), requested_by bigint NOT NULL REFERENCES cti.users(id),
 approved_by bigint REFERENCES cti.users(id), action text NOT NULL CHECK(action IN ('grant','revoke')),
 can_request boolean NOT NULL, can_approve boolean NOT NULL, can_revoke boolean NOT NULL,
 authority_until timestamptz, created_at timestamptz NOT NULL, request_until timestamptz NOT NULL,
 reason text NOT NULL, status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','invalidated','cancelled')),
 ended_at timestamptz, end_reason text,
 CHECK(target_user<>requested_by AND (approved_by IS NULL OR approved_by NOT IN (target_user,requested_by))),
 CHECK(request_until>created_at AND request_until<=created_at+interval '15 minutes'),
 CHECK((action='grant' AND (can_request OR can_approve OR can_revoke) AND authority_until IS NOT NULL AND isfinite(authority_until)) OR
 (action='revoke' AND NOT(can_request OR can_approve OR can_revoke) AND authority_until IS NULL)),
 CHECK(status<>'approved' OR approved_by IS NOT NULL));
CREATE INDEX v2_authority_proposals_scope ON cti.v2_authority_proposals(organization_id,target_user,status);
CREATE INDEX v2_authority_proposals_requester ON cti.v2_authority_proposals(requested_by,status);
ALTER TABLE cti.v2_authority_custodians ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_authority_custodians FORCE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_authority_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_authority_proposals FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_authority_custodians,cti.v2_authority_proposals FROM PUBLIC,cti_tenant_reader;
GRANT SELECT,DELETE ON cti.v2_authority_custodians TO cti_v2_authority_governance_owner;
GRANT SELECT,INSERT,UPDATE(status,approved_by,ended_at,end_reason) ON cti.v2_authority_proposals TO cti_v2_authority_governance_owner;
GRANT SELECT,INSERT,UPDATE(can_request,can_approve,can_revoke,valid_from,valid_until),DELETE ON cti.v2_privileged_authorities TO cti_v2_authority_governance_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint),cti.v2_lifecycle_maintenance_gate() TO cti_v2_authority_governance_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_authority_governance_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_authority_governance_owner;
CREATE POLICY v2_authority_governance_read ON cti.v2_authority_custodians FOR SELECT TO cti_v2_authority_governance_owner USING(true);
CREATE POLICY v2_authority_governance_remove ON cti.v2_authority_custodians FOR DELETE TO cti_v2_authority_governance_owner USING(true);
CREATE POLICY v2_authority_governance_read ON cti.v2_authority_proposals FOR SELECT TO cti_v2_authority_governance_owner USING(true);
CREATE POLICY v2_authority_governance_insert ON cti.v2_authority_proposals FOR INSERT TO cti_v2_authority_governance_owner WITH CHECK(status='pending');
CREATE POLICY v2_authority_governance_update ON cti.v2_authority_proposals FOR UPDATE TO cti_v2_authority_governance_owner USING(true) WITH CHECK(true);
CREATE POLICY v2_authority_governance_read ON cti.v2_privileged_authorities FOR SELECT TO cti_v2_authority_governance_owner USING(true);
CREATE POLICY v2_authority_governance_insert ON cti.v2_privileged_authorities FOR INSERT TO cti_v2_authority_governance_owner WITH CHECK(true);
CREATE POLICY v2_authority_governance_update ON cti.v2_privileged_authorities FOR UPDATE TO cti_v2_authority_governance_owner USING(true) WITH CHECK(true);
CREATE POLICY v2_authority_governance_remove ON cti.v2_privileged_authorities FOR DELETE TO cti_v2_authority_governance_owner USING(true);
CREATE POLICY v2_authority_governance_audit ON cti.audit_logs FOR INSERT TO cti_v2_authority_governance_owner WITH CHECK(actor_kind='user' AND event_status='success' AND action IN ('iam.authority.request','iam.authority.approve','iam.authority.cancel'));
CREATE FUNCTION cti.v2_authority_custodian_allowed(p_user bigint,p_org bigint,p_duty text) RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_user,p_org) AND EXISTS(SELECT 1 FROM cti.v2_authority_custodians s WHERE s.user_id=p_user AND s.organization_id=p_org AND s.duty=p_duty AND s.valid_from<=clock_timestamp() AND s.valid_until>clock_timestamp())
$fn$;
CREATE FUNCTION cti.v2_request_authority(p_org bigint,p_target bigint,p_action text,p_req boolean,p_app boolean,p_rev boolean,p_until timestamptz,p_reason text,p_audit uuid) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; t timestamptz; qid uuid;
BEGIN
 PERFORM cti.v2_lifecycle_maintenance_gate(); a:=cti.v2_actor_id(); t:=clock_timestamp();
 IF a IS NULL OR p_target IS NULL OR a=p_target OR p_audit IS NULL OR p_action IS NULL OR p_action NOT IN ('grant','revoke') OR p_req IS NULL OR p_app IS NULL OR p_rev IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR cti.v2_authority_custodian_allowed(a,p_org,'request') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Authority proposal denied' USING ERRCODE='42501'; END IF;
 IF p_action='grant' THEN
  IF cti.v2_has_membership(p_target,p_org) IS DISTINCT FROM TRUE OR NOT(p_req OR p_app OR p_rev) OR p_until IS NULL OR NOT isfinite(p_until) OR p_until<=t OR p_until>t+interval '90 days' THEN RAISE EXCEPTION 'Authority grant proposal denied' USING ERRCODE='42501'; END IF;
 ELSE
  IF p_req OR p_app OR p_rev OR p_until IS NOT NULL OR NOT EXISTS(SELECT 1 FROM cti.v2_privileged_authorities WHERE user_id=p_target AND organization_id=p_org) THEN RAISE EXCEPTION 'Authority revoke proposal denied' USING ERRCODE='42501'; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM cti.v2_authority_proposals WHERE organization_id=p_org AND target_user=p_target AND status='pending' AND request_until>t) THEN RAISE EXCEPTION 'Authority proposal already pending' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_authority_proposals(organization_id,target_user,requested_by,action,can_request,can_approve,can_revoke,authority_until,created_at,request_until,reason) VALUES(p_org,p_target,a,p_action,p_req,p_app,p_rev,p_until,t,least(t+interval '15 minutes',coalesce(p_until,t+interval '15 minutes')),p_reason) RETURNING id INTO qid;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,p_org,'iam.authority.request','authority_proposal',qid::text,'success',p_audit,jsonb_build_object('target_user',p_target,'action',p_action,'reason',p_reason)); RETURN qid;
END $fn$;
CREATE FUNCTION cti.v2_review_authority(p_id uuid) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); q cti.v2_authority_proposals%ROWTYPE;
BEGIN
 SELECT * INTO q FROM cti.v2_authority_proposals WHERE id=p_id;
 IF NOT FOUND OR a IS NULL OR (cti.v2_authority_custodian_allowed(a,q.organization_id,'request') IS DISTINCT FROM TRUE AND cti.v2_authority_custodian_allowed(a,q.organization_id,'approve') IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'Authority review denied' USING ERRCODE='42501'; END IF;
 RETURN to_jsonb(q);
END $fn$;
CREATE FUNCTION cti.v2_decide_authority(p_id uuid,p_action text,p_reason text,p_audit uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; t timestamptz; q cti.v2_authority_proposals%ROWTYPE;
BEGIN
 PERFORM cti.v2_lifecycle_maintenance_gate(); a:=cti.v2_actor_id(); t:=clock_timestamp();
 SELECT * INTO q FROM cti.v2_authority_proposals WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR a IS NULL OR a=q.target_user OR q.status<>'pending' OR p_audit IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR p_action IS NULL OR p_action NOT IN ('approve','cancel') THEN RAISE EXCEPTION 'Authority decision denied' USING ERRCODE='42501'; END IF;
 IF p_action='approve' THEN
  IF a=q.requested_by OR q.request_until<=t OR cti.v2_authority_custodian_allowed(a,q.organization_id,'approve') IS DISTINCT FROM TRUE OR cti.v2_authority_custodian_allowed(q.requested_by,q.organization_id,'request') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Authority approval denied' USING ERRCODE='42501'; END IF;
  IF q.action='grant' AND (q.authority_until<=t OR cti.v2_has_membership(q.target_user,q.organization_id) IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'Authority target denied' USING ERRCODE='42501'; END IF;
  -- Mark this proposal first; authority-row trigger invalidates only other pending proposals.
  UPDATE cti.v2_authority_proposals SET status='approved',approved_by=a,ended_at=t,end_reason=p_reason WHERE id=p_id;
  IF q.action='grant' THEN
   INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES(q.target_user,q.organization_id,q.can_request,q.can_approve,q.can_revoke,t,q.authority_until)
   ON CONFLICT(user_id,organization_id) DO UPDATE SET can_request=excluded.can_request,can_approve=excluded.can_approve,can_revoke=excluded.can_revoke,valid_from=excluded.valid_from,valid_until=excluded.valid_until;
  ELSE
   DELETE FROM cti.v2_privileged_authorities WHERE user_id=q.target_user AND organization_id=q.organization_id;
   IF NOT FOUND THEN RAISE EXCEPTION 'Authority already absent' USING ERRCODE='42501'; END IF;
  END IF;
 ELSE
  IF NOT ((a=q.requested_by AND cti.v2_authority_custodian_allowed(a,q.organization_id,'request') IS TRUE) OR cti.v2_authority_custodian_allowed(a,q.organization_id,'approve') IS TRUE) THEN RAISE EXCEPTION 'Authority cancellation denied' USING ERRCODE='42501'; END IF;
  UPDATE cti.v2_authority_proposals SET status='cancelled',ended_at=t,end_reason=p_reason WHERE id=p_id;
 END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,q.organization_id,'iam.authority.'||p_action,'authority_proposal',p_id::text,'success',p_audit,jsonb_build_object('target_user',q.target_user,'action',q.action,'reason',p_reason));
END $fn$;
-- A stale proposal cannot survive membership, identity, custody, or authority changes.
CREATE FUNCTION cti.v2_authority_proposal_invalidate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE u bigint; o bigint;
BEGIN
 IF TG_OP='UPDATE' AND NEW IS NOT DISTINCT FROM OLD THEN RETURN NULL; END IF;
 IF TG_TABLE_NAME='users' THEN
  IF NEW.is_active IS NOT DISTINCT FROM OLD.is_active AND NEW.v2_offboarded IS NOT DISTINCT FROM OLD.v2_offboarded AND NEW.auth_subject IS NOT DISTINCT FROM OLD.auth_subject AND NEW.organization_id IS NOT DISTINCT FROM OLD.organization_id THEN RETURN NULL; END IF;
  u:=OLD.id;
  DELETE FROM cti.v2_authority_custodians WHERE user_id=u;
 ELSIF TG_TABLE_NAME='organizations' THEN
  IF NEW.is_active IS NOT DISTINCT FROM OLD.is_active THEN RETURN NULL; END IF;
  o:=OLD.id;
  DELETE FROM cti.v2_authority_custodians WHERE organization_id=o;
 ELSE
  IF TG_OP='INSERT' THEN u:=NEW.user_id; ELSE u:=OLD.user_id; END IF;
  IF TG_TABLE_NAME<>'v2_db_actor_bindings' THEN IF TG_OP='INSERT' THEN o:=NEW.organization_id; ELSE o:=OLD.organization_id; END IF; END IF;
  IF TG_TABLE_NAME='v2_db_actor_bindings' AND TG_OP='UPDATE' THEN
   UPDATE cti.v2_authority_proposals SET status='invalidated',ended_at=clock_timestamp(),end_reason='binding changed' WHERE status='pending' AND (target_user=NEW.user_id OR requested_by=NEW.user_id);
  END IF;
  IF TG_TABLE_NAME='v2_org_memberships' AND TG_OP='UPDATE' THEN DELETE FROM cti.v2_authority_custodians WHERE user_id=u AND organization_id=o; END IF;
 END IF;
 UPDATE cti.v2_authority_proposals SET status='invalidated',ended_at=clock_timestamp(),end_reason='security context changed' WHERE status='pending' AND (o IS NULL OR organization_id=o) AND (u IS NULL OR target_user=u OR requested_by=u);
 RETURN NULL;
END $fn$;
ALTER FUNCTION cti.v2_authority_custodian_allowed(bigint,bigint,text) OWNER TO cti_v2_authority_governance_owner;
ALTER FUNCTION cti.v2_request_authority(bigint,bigint,text,boolean,boolean,boolean,timestamptz,text,uuid) OWNER TO cti_v2_authority_governance_owner;
ALTER FUNCTION cti.v2_review_authority(uuid) OWNER TO cti_v2_authority_governance_owner;
ALTER FUNCTION cti.v2_decide_authority(uuid,text,text,uuid) OWNER TO cti_v2_authority_governance_owner;
ALTER FUNCTION cti.v2_authority_proposal_invalidate() OWNER TO cti_v2_authority_governance_owner;
REVOKE ALL ON FUNCTION cti.v2_authority_custodian_allowed(bigint,bigint,text),cti.v2_request_authority(bigint,bigint,text,boolean,boolean,boolean,timestamptz,text,uuid),cti.v2_review_authority(uuid),cti.v2_decide_authority(uuid,text,text,uuid),cti.v2_authority_proposal_invalidate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_request_authority(bigint,bigint,text,boolean,boolean,boolean,timestamptz,text,uuid),cti.v2_review_authority(uuid),cti.v2_decide_authority(uuid,text,text,uuid) TO cti_tenant_reader;
CREATE TRIGGER v2_authority_proposal_review AFTER UPDATE OF is_active,v2_offboarded,auth_subject,organization_id ON cti.users FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
CREATE TRIGGER v2_authority_proposal_review AFTER UPDATE OF is_active ON cti.organizations FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
CREATE TRIGGER v2_authority_proposal_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_org_memberships FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
CREATE TRIGGER v2_authority_proposal_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_db_actor_bindings FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
CREATE TRIGGER v2_authority_proposal_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_privileged_authorities FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
CREATE TRIGGER v2_authority_proposal_review AFTER INSERT OR UPDATE OR DELETE ON cti.v2_authority_custodians FOR EACH ROW EXECUTE FUNCTION cti.v2_authority_proposal_invalidate();
