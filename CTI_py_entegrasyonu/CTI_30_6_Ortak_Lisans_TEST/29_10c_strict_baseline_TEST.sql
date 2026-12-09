-- TEST ONLY: run after synthetic fixture in verified disposable cluster.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regprocedure('cti.v2_privileged_assignment_guard()') IS NULL THEN RAISE EXCEPTION 'Isolated 29.10B required'; END IF;
END $guard$;
-- Preserve untracked rows for review without leaving a usable assignment.
CREATE TABLE cti.v2_privileged_baseline_quarantine AS
 SELECT ur.*, statement_timestamp() AS quarantined_at,
 'Untracked privileged assignment; fresh independent approval required'::text AS quarantine_reason
 FROM cti.v2_org_user_roles ur JOIN cti.roles r ON r.id=ur.role_id
 WHERE ur.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(r.name) IS NOT NULL;
ALTER TABLE cti.v2_privileged_baseline_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_privileged_baseline_quarantine FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_privileged_baseline_quarantine FROM PUBLIC,cti_tenant_reader;
DELETE FROM cti.v2_org_user_roles ur USING cti.roles r
 WHERE ur.role_id=r.id AND ur.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(r.name) IS NOT NULL;
-- Retain the guard and permission function ownership / grants from 29.10B.
CREATE OR REPLACE FUNCTION cti.v2_privileged_assignment_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE n text; q cti.v2_privileged_requests%ROWTYPE;
BEGIN
 SELECT name INTO n FROM cti.roles WHERE id=NEW.role_id;
 IF TG_TABLE_NAME<>'v2_org_user_roles' THEN
  IF cti.v2_privileged_expected(n) IS NOT NULL THEN RAISE EXCEPTION 'Privileged role requires direct assignment' USING ERRCODE='42501'; END IF;
 ELSE
  IF TG_OP='UPDATE' THEN
   IF OLD.v2_privileged_request_id IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'Tracked assignment immutable' USING ERRCODE='42501'; END IF;
  END IF;
  IF NEW.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(n) IS NOT NULL THEN RAISE EXCEPTION 'Privileged assignment requires approved request' USING ERRCODE='42501'; END IF;
  IF NEW.v2_privileged_request_id IS NOT NULL THEN
   SELECT * INTO q FROM cti.v2_privileged_requests WHERE id=NEW.v2_privileged_request_id;
   IF NOT FOUND OR q.status<>'approved' OR q.grant_until<=statement_timestamp() OR q.organization_id IS DISTINCT FROM NEW.organization_id OR q.target_user IS DISTINCT FROM NEW.user_id OR q.role_id IS DISTINCT FROM NEW.role_id OR cti.v2_privileged_expected(n) IS NULL THEN RAISE EXCEPTION 'Privileged assignment binding denied' USING ERRCODE='42501'; END IF;
  END IF;
 END IF;
 RETURN NEW;
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_has_permission(p_actor bigint,p_org bigint,p_code text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(
 SELECT 1 FROM cti.permissions p JOIN cti.role_permissions rp ON rp.permission_id=p.id JOIN cti.roles r ON r.id=rp.role_id
 WHERE p.code=p_code AND (r.v2_custom_org IS NULL OR (r.v2_custom_org=p_org AND NOT r.v2_custom_retired AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read')))
 AND (cti.v2_privileged_expected(r.name) IS NULL OR cti.v2_privileged_codes(r.id)=cti.v2_privileged_expected(r.name))
 AND (EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur WHERE ur.user_id=p_actor AND ur.organization_id=p_org AND ur.role_id=r.id AND ((ur.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(r.name) IS NULL) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests q WHERE q.id=ur.v2_privileged_request_id AND q.status='approved' AND q.grant_until>statement_timestamp() AND q.target_user=ur.user_id AND q.organization_id=ur.organization_id AND q.role_id=ur.role_id AND q.role_codes=cti.v2_privileged_expected(r.name))))
 OR (cti.v2_privileged_expected(r.name) IS NULL AND EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled AND g.organization_id=gu.organization_id JOIN cti.v2_group_roles gr ON gr.group_id=g.id WHERE gu.user_id=p_actor AND gu.organization_id=p_org AND gr.role_id=r.id))))
$fn$;

