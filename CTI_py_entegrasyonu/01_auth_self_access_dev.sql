\set ON_ERROR_STOP on
\pset pager off
\echo '4.6.B - SELF ACCESS PROFILE - TEST DATABASE ONLY'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='60s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
DO $guard$
BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432'
 OR session_user<>'postgres' OR current_user<>'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
  RAISE EXCEPTION 'Wrong test environment'; END IF;
 IF to_regprocedure('cti.v2_auth_self_profile_dev()') IS NULL
 OR to_regprocedure('cti.v2_has_permission(bigint,bigint,text)') IS NULL
 OR to_regprocedure('cti.v2_auth_self_access_dev()') IS NOT NULL THEN
  RAISE EXCEPTION 'Missing dependency or already installed; do not rerun'; END IF;
 IF (SELECT count(*) FROM cti.users WHERE id IN (1,900000000441,900000000442) AND is_active AND NOT v2_offboarded)<>3 THEN
  RAISE EXCEPTION 'Expected active development fixtures missing'; END IF;
END $guard$;
-- No caller-supplied user or organization ID. Primary organization only.
-- assigned_roles describes assignments, NOT an authorization decision.
CREATE FUNCTION cti.v2_auth_self_access_dev()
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
 FROM cti.v2_auth_self_profile_dev() sp
 JOIN cti.organizations o ON o.id=sp.organization_id AND o.is_active
 WHERE current_setting('transaction_isolation')='read committed'
   AND sp.user_id=cti.v2_actor_id()
$fn$;
ALTER FUNCTION cti.v2_auth_self_access_dev() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_auth_self_access_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev() TO cti_tenant_reader;
DO $acl$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid='cti.v2_auth_self_access_dev()'::regprocedure
  AND prosecdef AND provolatile='s' AND pronargs=0 AND proowner='cti_security_function_owner'::regrole
  AND proconfig=ARRAY['search_path=pg_catalog, cti, pg_temp'])
 OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
  WHERE p.oid='cti.v2_auth_self_access_dev()'::regprocedure
    AND a.grantee NOT IN ('cti_security_function_owner'::regrole::oid,'cti_tenant_reader'::regrole::oid))
 OR NOT has_function_privilege('cti_tenant_reader','cti.v2_auth_self_access_dev()','EXECUTE') THEN
  RAISE EXCEPTION 'Unexpected function security'; END IF;
 IF EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev()) THEN RAISE EXCEPTION 'Unbound administrator received profile'; END IF;
END $acl$;
\echo BSQL01 PASS - restricted self-only function and unbound actor denied
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
  SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=1 AND a.organization_id=1
  AND a.email='demo@example.invalid' AND a.organization_name='els'
  AND a.assigned_roles=ARRAY['CTI v2 Viewer']::text[] AND a.effective_permissions=ARRAY['stix.object.read']::text[])
 THEN RAISE EXCEPTION 'Demo access profile mismatch'; END IF;
 IF has_table_privilege(session_user,'cti.users','SELECT') OR has_table_privilege(session_user,'cti.roles','SELECT')
 OR has_table_privilege(session_user,'cti.permissions','SELECT') OR has_table_privilege(session_user,'cti.v2_org_user_roles','SELECT')
 THEN RAISE EXCEPTION 'Unexpected direct catalog access'; END IF;
END $t$;
SELECT * FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
  SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000441 AND a.organization_id=1
  AND a.email='analyst@example.invalid' AND a.organization_name='els'
  AND a.assigned_roles=ARRAY['CTI v2 Analyst']::text[]
  AND a.effective_permissions @> ARRAY['source.document.read','stix.object.read','taxii.collection.read']::text[]
  AND cardinality(a.effective_permissions)=3)
 THEN RAISE EXCEPTION 'Analyst access profile mismatch'; END IF;
END $t$;
SELECT * FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
  SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000442 AND a.organization_id=900000000441
  AND a.email='foreign@example.invalid' AND a.organization_name='CTI 4.4 isolated development organization'
  AND a.assigned_roles=ARRAY['CTI v2 Viewer']::text[] AND a.effective_permissions=ARRAY['stix.object.read']::text[])
 THEN RAISE EXCEPTION 'Foreign access profile mismatch'; END IF;
END $t$;
SELECT * FROM cti.v2_auth_self_access_dev();
RESET SESSION AUTHORIZATION;
\echo BSQL02 PASS - three distinct real actor profiles and permissions
-- Reversible test: only dedicated analyst fixture; no lasting IAM changes.
SAVEPOINT role_test;
DO $test$ BEGIN
 IF (SELECT count(*) FROM cti.v2_org_user_roles WHERE user_id=900000000441 AND organization_id=1)<>1
 OR EXISTS(SELECT 1 FROM cti.v2_group_users WHERE user_id=900000000441 AND organization_id=1)
 THEN RAISE EXCEPTION 'Unexpected analyst fixture assignments'; END IF;
 DELETE FROM cti.v2_org_user_roles ur USING cti.roles r
 WHERE ur.user_id=900000000441 AND ur.organization_id=1 AND ur.role_id=r.id
 AND r.name='CTI v2 Analyst' AND ur.v2_privileged_request_id IS NULL;
 IF NOT FOUND THEN RAISE EXCEPTION 'Expected analyst assignment absent'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF (SELECT count(*) FROM cti.v2_auth_self_access_dev())<>1 OR NOT EXISTS(
  SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441
  AND cardinality(assigned_roles)=0 AND cardinality(effective_permissions)=0)
 THEN RAISE EXCEPTION 'Revoked role permissions still present'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO role_test;
RELEASE role_test;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev()
 WHERE user_id=900000000441 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3)
 THEN RAISE EXCEPTION 'Role restoration failed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo BSQL03 PASS - permission removal and restoration verified in savepoint
COMMIT;
\echo '4.6.B SQL ACCESS PROFILE COMMIT COMPLETE - TEST DATABASE ONLY'
