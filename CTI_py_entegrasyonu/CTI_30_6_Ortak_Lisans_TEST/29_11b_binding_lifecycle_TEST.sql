-- TEST ONLY. Binding identifiers are local PostgreSQL cluster identities.
DO $guard$ BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR to_regclass('cti.v2_operator_authorizations') IS NULL THEN RAISE EXCEPTION 'Isolated 29.11A required'; END IF;
END $guard$;
ALTER TABLE cti.v2_db_actor_bindings ADD COLUMN db_role_oid oid;
UPDATE cti.v2_db_actor_bindings b SET db_role_oid=r.oid FROM pg_catalog.pg_roles r WHERE r.rolname=b.db_role;
-- Missing roles require reconciliation, not silent reattachment.
ALTER TABLE cti.v2_db_actor_bindings ALTER COLUMN db_role_oid SET NOT NULL;
CREATE FUNCTION cti.v2_binding_lifecycle_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE actual_oid oid;
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN
  RAISE EXCEPTION 'Binding history must be retained' USING ERRCODE='42501';
 ELSIF TG_OP='INSERT' THEN
  SELECT oid INTO actual_oid FROM pg_catalog.pg_roles WHERE rolname=NEW.db_role;
  IF actual_oid IS NULL OR (NEW.db_role_oid IS NOT NULL AND NEW.db_role_oid<>actual_oid) THEN
   RAISE EXCEPTION 'Binding role identity invalid' USING ERRCODE='42501'; END IF;
  NEW.db_role_oid:=actual_oid;
  RETURN NEW;
 ELSE
  IF NEW.db_role IS DISTINCT FROM OLD.db_role OR NEW.user_id IS DISTINCT FROM OLD.user_id
   OR NEW.db_role_oid IS DISTINCT FROM OLD.db_role_oid OR NEW.created_at IS DISTINCT FROM OLD.created_at
   OR (NOT OLD.enabled AND NEW.enabled) THEN
   RAISE EXCEPTION 'Binding immutable or retired' USING ERRCODE='42501'; END IF;
  RETURN NEW;
 END IF;
END $fn$;
REVOKE ALL ON FUNCTION cti.v2_binding_lifecycle_guard() FROM PUBLIC;
CREATE TRIGGER v2_binding_lifecycle_guard BEFORE INSERT OR UPDATE OR DELETE ON cti.v2_db_actor_bindings
FOR EACH ROW EXECUTE FUNCTION cti.v2_binding_lifecycle_guard();
CREATE TRIGGER v2_binding_no_truncate BEFORE TRUNCATE ON cti.v2_db_actor_bindings
FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_binding_lifecycle_guard();
ALTER TABLE cti.v2_db_actor_bindings ENABLE ALWAYS TRIGGER v2_binding_lifecycle_guard;
ALTER TABLE cti.v2_db_actor_bindings ENABLE ALWAYS TRIGGER v2_binding_no_truncate;
CREATE OR REPLACE FUNCTION cti.v2_actor_id()
RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT u.id FROM cti.v2_db_actor_bindings b
 JOIN pg_catalog.pg_roles r ON r.rolname=b.db_role AND r.oid=b.db_role_oid
 JOIN cti.users u ON u.id=b.user_id AND u.is_active IS TRUE
 JOIN cti.organizations o ON o.id=u.organization_id AND o.is_active IS TRUE
 WHERE current_setting('transaction_isolation')='read committed'
 AND b.db_role=SESSION_USER::name AND b.enabled IS TRUE
 AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
$fn$;
-- A changed account identity or home organization must not retain its old DB login binding.
CREATE FUNCTION cti.v2_retire_changed_identity() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF NEW.auth_subject IS DISTINCT FROM OLD.auth_subject OR NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
  UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE user_id=OLD.id AND enabled;
 END IF;
 RETURN NULL;
END $fn$;
ALTER FUNCTION cti.v2_retire_changed_identity() OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_retire_changed_identity() FROM PUBLIC;
CREATE TRIGGER v2_retire_changed_identity AFTER UPDATE OF auth_subject,organization_id ON cti.users
FOR EACH ROW EXECUTE FUNCTION cti.v2_retire_changed_identity();
