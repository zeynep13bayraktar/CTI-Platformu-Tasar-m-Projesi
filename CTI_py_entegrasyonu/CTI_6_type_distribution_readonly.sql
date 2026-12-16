\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 6 - READ ONLY TYPE DISTRIBUTION'
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL statement_timeout = '5min';
SET LOCAL lock_timeout = '5s';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
SET LOCAL row_security = on;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
 RAISE EXCEPTION 'Wrong test environment'; END IF;
END $guard$;
\echo '1 - MITRE gate'
SELECT active, valid_until, active AND valid_until > statement_timestamp() AS currently_valid
FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo '2 - All stored versions by type (admin diagnostic only)'
SELECT object_type, count(*) AS versions, count(DISTINCT stix_id) AS distinct_objects
FROM cti.stix_object_versions GROUP BY object_type ORDER BY object_type;
\echo '3 - Actual Demo role visibility (RLS)'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $actor$
BEGIN
 IF session_user <> 'cti_api_demo_login' OR current_user <> 'cti_api_demo_login'
 OR cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN
 RAISE EXCEPTION 'Demo actor or RLS mismatch'; END IF;
END $actor$;
SELECT session_user AS actor_role, cti.v2_actor_id() AS actor_id,
 row_security_active('cti.stix_object_versions'::regclass) AS rls_active;
SELECT object_type, count(*) AS versions, count(DISTINCT stix_id) AS distinct_objects
FROM cti.stix_object_versions GROUP BY object_type ORDER BY object_type;
RESET SESSION AUTHORIZATION;
ROLLBACK;
\echo 'STAGE 6 TYPE DISTRIBUTION COMPLETE - READ ONLY'
