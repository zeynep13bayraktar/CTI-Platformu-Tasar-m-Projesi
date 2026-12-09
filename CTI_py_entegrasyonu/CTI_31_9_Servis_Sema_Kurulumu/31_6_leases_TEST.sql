-- Isolated candidate, requires 31.2 through 31.5.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
CREATE TABLE cti.v2_ingest_work_leases(
 item_id bigint NOT NULL REFERENCES cti.stix_ingestion_items(id) ON DELETE RESTRICT,
 stage text NOT NULL CHECK (stage IN ('validate','import')),
 token uuid NOT NULL UNIQUE,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(item_id,stage)
);
ALTER TABLE cti.v2_ingest_work_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_ingest_work_leases FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_ingest_work_leases FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE,DELETE ON cti.v2_ingest_work_leases TO cti_validation_function_owner,cti_v2_importer_rpc_owner;
CREATE POLICY validation_lease ON cti.v2_ingest_work_leases TO cti_validation_function_owner USING (stage='validate') WITH CHECK(stage='validate');
CREATE POLICY import_lease ON cti.v2_ingest_work_leases TO cti_v2_importer_rpc_owner USING (stage='import') WITH CHECK(stage='import');
-- Narrow internal owner for page-run completion. Never a login or service membership.
CREATE ROLE cti_v2_ingest_finalizer_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA cti TO cti_v2_ingest_finalizer_owner;
GRANT SELECT (id,run_id,source_id,external_key,content_hash,original_url) ON cti.raw_documents TO cti_v2_ingest_finalizer_owner;
GRANT SELECT (id,document_id,status) ON cti.stix_ingestion_items TO cti_v2_ingest_finalizer_owner;
GRANT SELECT (id,source_id,status,fetched_count,processed_count,started_at,finished_at),UPDATE(status,processed_count,finished_at) ON cti.collection_runs TO cti_v2_ingest_finalizer_owner;
CREATE POLICY v2_finalizer_raw ON cti.raw_documents FOR SELECT TO cti_v2_ingest_finalizer_owner USING(source_id=1 AND external_key='v2.taxii.page.sha256:'||content_hash AND original_url='https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/');
CREATE POLICY v2_finalizer_items ON cti.stix_ingestion_items FOR SELECT TO cti_v2_ingest_finalizer_owner USING(EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_finalizer_run_read ON cti.collection_runs FOR SELECT TO cti_v2_ingest_finalizer_owner USING(source_id=1 AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.run_id=collection_runs.id AND d.source_id=1));
CREATE POLICY v2_finalizer_run_update ON cti.collection_runs FOR UPDATE TO cti_v2_ingest_finalizer_owner USING(source_id=1 AND status='pending' AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.run_id=collection_runs.id AND d.source_id=1)) WITH CHECK(source_id=1 AND status IN ('pending','completed','partial','failed') AND processed_count<=fetched_count AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.run_id=collection_runs.id AND d.source_id=1));
CREATE FUNCTION cti.v2_finalize_ingest_page(p_item bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_doc bigint; v_run bigint; v_expected integer; v_count integer; v_done integer; v_ok integer;
BEGIN
 PERFORM pg_advisory_xact_lock(3102,1);
 SELECT d.id,r.id,r.fetched_count INTO v_doc,v_run,v_expected
 FROM cti.stix_ingestion_items i JOIN cti.raw_documents d ON d.id=i.document_id
 JOIN cti.collection_runs r ON r.id=d.run_id AND r.source_id=d.source_id
 WHERE i.id=p_item AND r.status='pending';
 IF NOT FOUND THEN RAISE EXCEPTION 'page not eligible' USING ERRCODE='42501'; END IF;
 SELECT count(*),count(*) FILTER(WHERE status IN ('imported','duplicate','conflict','rejected','failed')),
 count(*) FILTER(WHERE status IN ('imported','duplicate')) INTO v_count,v_done,v_ok
 FROM cti.stix_ingestion_items WHERE document_id=v_doc;
 IF v_expected NOT BETWEEN 1 AND 100 OR v_count<>v_expected OR
 (SELECT count(*) FROM cti.raw_documents WHERE run_id=v_run)<>1 THEN RAISE EXCEPTION 'inconsistent page run'; END IF;
 UPDATE cti.collection_runs SET processed_count=v_done,
 status=CASE WHEN v_done<v_expected THEN 'pending' WHEN v_ok=v_expected THEN 'completed' WHEN v_ok=0 THEN 'failed' ELSE 'partial' END,
 finished_at=CASE WHEN v_done=v_expected THEN greatest(clock_timestamp(),started_at) ELSE NULL END
 WHERE id=v_run;
 IF NOT FOUND THEN RAISE EXCEPTION 'page finalization failed'; END IF;
END $$;
ALTER FUNCTION cti.v2_finalize_ingest_page(bigint) OWNER TO cti_v2_ingest_finalizer_owner;
REVOKE ALL ON FUNCTION cti.v2_finalize_ingest_page(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_finalize_ingest_page(bigint) TO cti_validation_function_owner,cti_v2_importer_rpc_owner;

CREATE FUNCTION cti.v2_claim_validation(p_limit integer,p_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE q record; v_token uuid; v_exp timestamptz; v_out jsonb:='[]'::jsonb; v_now timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid claim' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 FOR q IN SELECT a.* FROM cti.v2_validator_candidates(NULL,2147483647) a
 WHERE NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=a.item_id AND l.stage='validate' AND l.expires_at>v_now)
 ORDER BY a.item_id LIMIT p_limit LOOP
  v_token:=gen_random_uuid(); v_exp:=clock_timestamp()+make_interval(secs=>p_seconds);
  INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at) VALUES(q.item_id,'validate',v_token,v_exp)
  ON CONFLICT(item_id,stage) DO UPDATE SET token=EXCLUDED.token,expires_at=EXCLUDED.expires_at;
  v_out:=v_out||jsonb_build_array(jsonb_build_object('item_id',q.item_id,'token',v_token,'expires_at',v_exp,'payload',q.payload));
 END LOOP;
 RETURN v_out;
END $$;
ALTER FUNCTION cti.v2_claim_validation(integer,integer) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_claim_validation(integer,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_claim_validation(integer,integer) TO cti_stix_validator_service;
REVOKE EXECUTE ON FUNCTION cti.v2_list_validation_queue(integer),cti.v2_submit_validation(bigint,jsonb,boolean,jsonb) FROM cti_stix_validator_service;

CREATE FUNCTION cti.v2_claim_import(p_limit integer,p_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE q record; v_token uuid; v_exp timestamptz; v_out jsonb:='[]'::jsonb; v_now timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid claim' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 FOR q IN SELECT a.* FROM cti.v2_import_candidates(NULL,2147483647) a
 WHERE NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=a.item_id AND l.stage='import' AND l.expires_at>v_now)
 ORDER BY a.item_id LIMIT p_limit LOOP
  v_token:=gen_random_uuid(); v_exp:=clock_timestamp()+make_interval(secs=>p_seconds);
  INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at) VALUES(q.item_id,'import',v_token,v_exp)
  ON CONFLICT(item_id,stage) DO UPDATE SET token=EXCLUDED.token,expires_at=EXCLUDED.expires_at;
  v_out:=v_out||jsonb_build_array(jsonb_build_object('item_id',q.item_id,'token',v_token,'expires_at',v_exp));
 END LOOP;
 RETURN v_out;
END $$;
ALTER FUNCTION cti.v2_claim_import(integer,integer) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_claim_import(integer,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_claim_import(integer,integer) TO cti_v2_import_service;
REVOKE EXECUTE ON FUNCTION cti.v2_list_import_queue(integer),cti.v2_import_item(bigint) FROM cti_v2_import_service;

CREATE FUNCTION cti.v2_finish_validation(p_item bigint,p_token uuid,p_payload jsonb,p_valid boolean,p_issues jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_result jsonb;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='validate' AND token=p_token AND expires_at>clock_timestamp()) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 IF p_valid IS NULL OR p_issues IS NULL OR jsonb_typeof(p_issues)<>'array' THEN RAISE EXCEPTION 'invalid validation result' USING ERRCODE='22023'; END IF;
 -- Strict import policy: warnings as well as errors require review; reject, do not strand.
 v_result:=cti.v2_submit_validation(p_item,p_payload,p_valid AND p_issues='[]'::jsonb,p_issues);
 PERFORM cti.v2_finalize_ingest_page(p_item);
 DELETE FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='validate' AND token=p_token;
 RETURN v_result;
END $$;
ALTER FUNCTION cti.v2_finish_validation(bigint,uuid,jsonb,boolean,jsonb) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_finish_validation(bigint,uuid,jsonb,boolean,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_finish_validation(bigint,uuid,jsonb,boolean,jsonb) TO cti_stix_validator_service;

CREATE FUNCTION cti.v2_finish_import(p_item bigint,p_token uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_result jsonb;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='import' AND token=p_token AND expires_at>clock_timestamp()) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 v_result:=cti.v2_import_item(p_item);
 PERFORM cti.v2_finalize_ingest_page(p_item);
 DELETE FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='import' AND token=p_token;
 RETURN v_result;
END $$;
ALTER FUNCTION cti.v2_finish_import(bigint,uuid) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_finish_import(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_finish_import(bigint,uuid) TO cti_v2_import_service;
