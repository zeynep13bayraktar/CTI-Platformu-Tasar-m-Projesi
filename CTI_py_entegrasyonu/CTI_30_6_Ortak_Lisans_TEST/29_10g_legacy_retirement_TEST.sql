-- TEST ONLY. The legacy assignment table stays present for compatibility and cleanup.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR current_setting('port') <> '55432'
 OR to_regclass('cti.v2_root_transition_events') IS NULL THEN
   RAISE EXCEPTION 'Isolated 29.10F required';
 END IF;
END $guard$;
LOCK TABLE cti.user_roles IN ACCESS EXCLUSIVE MODE;
DO $check$
BEGIN
 IF EXISTS (SELECT 1 FROM cti.user_roles) THEN
   RAISE EXCEPTION 'Legacy assignments exist: review and reconcile before retirement';
 END IF;
END $check$;
CREATE FUNCTION cti.v2_legacy_assignment_closed() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 RAISE EXCEPTION 'Legacy role assignments are closed; use the approved v2 path' USING ERRCODE='42501';
END $fn$;
REVOKE ALL ON FUNCTION cti.v2_legacy_assignment_closed() FROM PUBLIC;
CREATE TRIGGER v2_legacy_assignment_closed
BEFORE INSERT OR UPDATE ON cti.user_roles
FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_legacy_assignment_closed();
ALTER TABLE cti.user_roles ENABLE ALWAYS TRIGGER v2_legacy_assignment_closed;
-- Retain DELETE for the existing offboarding RPC; no schema or FK removal.
REVOKE INSERT,UPDATE,TRUNCATE ON cti.user_roles FROM PUBLIC,cti_tenant_reader;
