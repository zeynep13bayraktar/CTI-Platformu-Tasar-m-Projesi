-- TEST ONLY: isolated PostgreSQL candidate after 29.10H.
DO $guard$ BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR to_regclass('cti.v2_operator_authorizations') IS NULL THEN
 RAISE EXCEPTION 'Isolated 29.10H required'; END IF;
END $guard$;
-- Do not change owner, signature, grants, or identity source.
-- Explicitly deny other transaction isolation levels at both common gates.
CREATE OR REPLACE FUNCTION cti.v2_actor_id()
RETURNS BIGINT LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT u.id FROM cti.v2_db_actor_bindings b
 JOIN cti.users u ON u.id=b.user_id AND u.is_active IS TRUE
 JOIN cti.organizations o ON o.id=u.organization_id AND o.is_active IS TRUE
 WHERE current_setting('transaction_isolation')='read committed'
 AND b.db_role=SESSION_USER::NAME AND b.enabled IS TRUE
$fn$;

CREATE OR REPLACE FUNCTION cti.v2_has_permission(p_actor bigint,p_org bigint,p_code text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT current_setting('transaction_isolation')='read committed' AND cti.v2_has_membership(p_actor,p_org) AND EXISTS(
 SELECT 1 FROM cti.permissions p JOIN cti.role_permissions rp ON rp.permission_id=p.id JOIN cti.roles r ON r.id=rp.role_id
 WHERE p.code=p_code AND (r.v2_custom_org IS NULL OR (r.v2_custom_org=p_org AND NOT r.v2_custom_retired AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read')))
 AND (cti.v2_privileged_expected(r.name) IS NULL OR cti.v2_privileged_codes(r.id)=cti.v2_privileged_expected(r.name))
 AND (EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur WHERE ur.user_id=p_actor AND ur.organization_id=p_org AND ur.role_id=r.id AND ((ur.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(r.name) IS NULL) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests q WHERE q.id=ur.v2_privileged_request_id AND q.status='approved' AND q.grant_until>statement_timestamp() AND q.target_user=ur.user_id AND q.organization_id=ur.organization_id AND q.role_id=ur.role_id AND q.role_codes=cti.v2_privileged_expected(r.name))))
 OR (cti.v2_privileged_expected(r.name) IS NULL AND EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled AND g.organization_id=gu.organization_id JOIN cti.v2_group_roles gr ON gr.group_id=g.id WHERE gu.user_id=p_actor AND gu.organization_id=p_org AND gr.role_id=r.id))))
$fn$;
