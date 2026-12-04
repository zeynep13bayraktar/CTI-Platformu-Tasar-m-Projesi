-- Disposable-cluster candidate only. Shared gate with the three service mutation RPCs.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
CREATE FUNCTION cti.v2_ingest_lifecycle_gate() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(3102,1);
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION cti.v2_ingest_lifecycle_gate() FROM PUBLIC;
-- Statement-level: acquire before ordinary row modification. Conservative global gate.
CREATE TRIGGER v2_ingest_lifecycle_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON cti.data_sources FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_ingest_lifecycle_gate();
CREATE TRIGGER v2_ingest_lifecycle_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON cti.organizations FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_ingest_lifecycle_gate();
