\set ON_ERROR_STOP on
\pset pager off
\echo '4.3.G - MITRE LOCAL READ - DEV REVOKE (COMMIT)'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '10min';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong test environment'; END IF;
END $guard$;
UPDATE cti.v2_mitre_review_gate_dev SET active=false,invalidated_at=clock_timestamp(),invalidation_reason='manual administrator revocation' WHERE singleton AND active;
SELECT active,invalidated_at,invalidation_reason FROM cti.v2_mitre_review_gate_dev;
COMMIT;
\echo 'G REVOKE COMMIT COMPLETE'
