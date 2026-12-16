\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout='3s';
SET LOCAL statement_timeout='30s';
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet OR current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'Wrong DEV environment'; END IF;
END $guard$;
SELECT cti.pipeline_revoke_dev(900000000441,1,'development browser validation complete');
COMMIT;
\echo PIPELINE ANALYST DEV REVOCATION COMPLETE
