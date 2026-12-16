\set ON_ERROR_STOP on
\pset pager off
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='30s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong test environment'; END IF;
 IF to_regprocedure('cti.v2_auth_self_profile_dev()') IS NOT NULL THEN RAISE EXCEPTION 'Already installed; do not rerun'; END IF;
 IF (SELECT count(*) FROM cti.users WHERE id IN (1,900000000441,900000000442) AND is_active AND NOT v2_offboarded)<>3 THEN RAISE EXCEPTION 'Missing active fixtures'; END IF;
END $guard$;
CREATE FUNCTION cti.v2_auth_self_profile_dev() RETURNS TABLE(user_id bigint, organization_id bigint, email text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' AS $fn$
 SELECT u.id,u.organization_id,lower(btrim(u.email))::text
 FROM cti.users u
 WHERE u.id=cti.v2_actor_id() AND u.is_active IS TRUE AND u.v2_offboarded IS FALSE
 AND cti.v2_has_membership(u.id,u.organization_id)
$fn$;
ALTER FUNCTION cti.v2_auth_self_profile_dev() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_auth_self_profile_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_profile_dev() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.oid='cti.v2_auth_self_profile_dev()'::regprocedure AND a.grantee NOT IN ('cti_security_function_owner'::regrole::oid,'cti_tenant_reader'::regrole::oid)) THEN RAISE EXCEPTION 'Unexpected ACL'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid='cti.v2_auth_self_profile_dev()'::regprocedure AND prosecdef AND proowner='cti_security_function_owner'::regrole AND proconfig=ARRAY['search_path=pg_catalog, cti, pg_temp']) THEN RAISE EXCEPTION 'Unsafe function'; END IF;
END $acl$;
\echo GSQL01 PASS - restricted self profile function
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN IF (SELECT count(*) FROM cti.v2_auth_self_profile_dev())<>1 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_dev() WHERE user_id=1 AND organization_id=1 AND email='demo@example.invalid') THEN RAISE EXCEPTION 'Demo profile mismatch'; END IF; IF has_table_privilege(session_user,'cti.users','SELECT') THEN RAISE EXCEPTION 'Unexpected direct user table grant'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF (SELECT count(*) FROM cti.v2_auth_self_profile_dev())<>1 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_dev() WHERE user_id=900000000441 AND organization_id=1 AND email='analyst@example.invalid') THEN RAISE EXCEPTION 'Analyst profile mismatch'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF (SELECT count(*) FROM cti.v2_auth_self_profile_dev())<>1 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND email='foreign@example.invalid') THEN RAISE EXCEPTION 'Foreign profile mismatch'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo GSQL02 PASS - three isolated profiles
SAVEPOINT membership_test;
UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=900000000441 AND organization_id=1;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_dev()) THEN RAISE EXCEPTION 'Disabled membership returned profile'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO membership_test;
RELEASE membership_test;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN IF NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_dev() WHERE user_id=900000000441) THEN RAISE EXCEPTION 'Membership rollback failed'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo GSQL03 PASS - disabled membership denied and rolled back
COMMIT;
\echo GSQL COMMIT COMPLETE - TEST DATABASE ONLY
