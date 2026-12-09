-- Isolated candidate, requires 31.2 through 31.6.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
ALTER TABLE cti.v2_ingest_work_leases ADD COLUMN claim_count integer NOT NULL DEFAULT 1 CHECK(claim_count BETWEEN 1 AND 3), ADD COLUMN claimed_at timestamptz NOT NULL DEFAULT clock_timestamp();
-- Dedicated append-only journal. No payload, secret, token or foreign object ID.
CREATE TABLE cti.v2_ingest_service_events (
 event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor name NOT NULL DEFAULT session_user,
 owner_role name NOT NULL DEFAULT current_user,
 stage text NOT NULL CHECK(stage IN ('collect','validate','import')),
 event text NOT NULL CHECK(event IN ('queued','already_queued','claimed','reclaimed','renewed','exhausted','validated','rejected','imported','duplicate','conflict')),
 item_id bigint,
 document_id bigint,
 claim_count integer CHECK(claim_count BETWEEN 1 AND 3),
 CHECK ((stage='collect' AND document_id IS NOT NULL AND item_id IS NULL AND claim_count IS NULL AND event IN ('queued','already_queued')) OR
 (stage='validate' AND item_id IS NOT NULL AND document_id IS NULL AND claim_count IS NOT NULL AND event IN ('claimed','reclaimed','renewed','exhausted','validated','rejected')) OR
 (stage='import' AND item_id IS NOT NULL AND document_id IS NULL AND claim_count IS NOT NULL AND event IN ('claimed','reclaimed','renewed','exhausted','imported','duplicate','conflict')))
);
ALTER TABLE cti.v2_ingest_service_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_ingest_service_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_ingest_service_events FROM PUBLIC;
CREATE FUNCTION cti.v2_ingest_event_immutable() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $$ BEGIN RAISE EXCEPTION 'append only journal' USING ERRCODE='42501'; END $$;
REVOKE ALL ON FUNCTION cti.v2_ingest_event_immutable() FROM PUBLIC;
CREATE TRIGGER v2_ingest_event_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON cti.v2_ingest_service_events FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_ingest_event_immutable();
GRANT INSERT (stage,event,item_id,document_id,claim_count) ON cti.v2_ingest_service_events TO cti_v2_collector_rpc_owner;
CREATE POLICY event_collect ON cti.v2_ingest_service_events FOR INSERT TO cti_v2_collector_rpc_owner WITH CHECK(stage='collect' AND actor=session_user AND owner_role=current_user);
GRANT INSERT (stage,event,item_id,document_id,claim_count) ON cti.v2_ingest_service_events TO cti_validation_function_owner;
CREATE POLICY event_validate ON cti.v2_ingest_service_events FOR INSERT TO cti_validation_function_owner WITH CHECK(stage='validate' AND actor=session_user AND owner_role=current_user);
GRANT INSERT (stage,event,item_id,document_id,claim_count) ON cti.v2_ingest_service_events TO cti_v2_importer_rpc_owner;
CREATE POLICY event_import ON cti.v2_ingest_service_events FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK(stage='import' AND actor=session_user AND owner_role=current_user);
CREATE OR REPLACE FUNCTION cti.v2_collect_taxii_page(p_raw text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE
 v_env jsonb; v_n integer; v_hash text; v_key text; v_doc bigint; v_run bigint; v_old text;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='22023'; END IF;
 -- fixed source and collection in this first candidate; no caller-supplied source/owner/URL.
 IF p_raw IS NULL OR octet_length(convert_to(p_raw,'UTF8'))>33554432 OR NOT (p_raw IS JSON OBJECT WITH UNIQUE KEYS) THEN RAISE EXCEPTION 'invalid raw JSON' USING ERRCODE='22023'; END IF;
 v_env:=p_raw::jsonb;
 IF jsonb_typeof(v_env->'objects') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'objects array required' USING ERRCODE='22023'; END IF;
 v_n:=jsonb_array_length(v_env->'objects');
 IF v_n<1 OR v_n>100 OR EXISTS(SELECT 1 FROM jsonb_array_elements(v_env->'objects') a(obj) WHERE jsonb_typeof(obj)<>'object') THEN RAISE EXCEPTION 'invalid page objects' USING ERRCODE='22023'; END IF;
 IF v_env ? 'more' AND jsonb_typeof(v_env->'more') IS DISTINCT FROM 'boolean' THEN RAISE EXCEPTION 'invalid more flag' USING ERRCODE='22023'; END IF;
 IF v_env->'more'='true'::jsonb AND (jsonb_typeof(v_env->'next') IS DISTINCT FROM 'string' OR length(v_env->>'next') NOT BETWEEN 1 AND 8192) THEN RAISE EXCEPTION 'invalid next token' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS (SELECT 1 FROM cti.data_sources s JOIN cti.organizations o ON o.id=s.owner_organization_id
    WHERE s.id=1 AND s.enabled AND s.source_type='taxii' AND s.base_url='https://attack-taxii.mitre.org/api/v21/' AND NOT s.redistribution_allowed AND o.is_active AND o.v2_platform_owner) THEN
    RAISE EXCEPTION 'source not eligible' USING ERRCODE='42501';
 END IF;
 v_hash:=encode(sha256(convert_to(p_raw,'UTF8')),'hex'); v_key:='v2.taxii.page.sha256:'||v_hash;
 SELECT id,run_id,raw_text INTO v_doc,v_run,v_old FROM cti.raw_documents WHERE source_id=1 AND external_key=v_key;
 IF FOUND THEN
   IF v_old IS DISTINCT FROM p_raw THEN RAISE EXCEPTION 'raw hash collision or inconsistent record'; END IF;
   INSERT INTO cti.v2_ingest_service_events(stage,event,document_id) VALUES('collect','already_queued',v_doc);
   RETURN jsonb_build_object('status','already_queued','document_id',v_doc,'run_id',v_run,'count',v_n,'sha256',v_hash);
 END IF;
 INSERT INTO cti.collection_runs(source_id,status,fetched_count,processed_count) VALUES(1,'pending',v_n,0) RETURNING id INTO v_run;
 INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,raw_payload,raw_text,content_hash)
 VALUES(1,v_run,v_key,'https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/',v_env,p_raw,v_hash) RETURNING id INTO v_doc;
 INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status)
 SELECT v_doc,(n-1)::integer,obj,'queued' FROM jsonb_array_elements(v_env->'objects') WITH ORDINALITY AS a(obj,n);
 INSERT INTO cti.v2_ingest_service_events(stage,event,document_id) VALUES('collect','queued',v_doc);
 RETURN jsonb_build_object('status','queued','document_id',v_doc,'run_id',v_run,'count',v_n,'sha256',v_hash);
END $$;
CREATE POLICY v2_validate_exhausted ON cti.stix_ingestion_items FOR UPDATE TO cti_validation_function_owner
 USING(status='queued' AND EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=stix_ingestion_items.id AND l.stage='validate' AND l.claim_count=3 AND l.expires_at<=clock_timestamp()))
 WITH CHECK(status='failed' AND imported_version_id IS NULL AND conflict_id IS NULL AND EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=stix_ingestion_items.id AND l.stage='validate' AND l.claim_count=3 AND l.expires_at<=clock_timestamp()));
CREATE OR REPLACE FUNCTION cti.v2_claim_validation(p_limit integer,p_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE q record; v_token uuid; v_exp timestamptz; v_out jsonb:='[]'::jsonb; v_now timestamptz; v_attempt integer;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid claim' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 FOR q IN SELECT a.* FROM cti.v2_validator_candidates(NULL,2147483647) a
 WHERE NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=a.item_id AND l.stage='validate' AND l.expires_at>v_now)
 ORDER BY a.item_id LIMIT p_limit LOOP
  SELECT claim_count INTO v_attempt FROM cti.v2_ingest_work_leases WHERE item_id=q.item_id AND stage='validate';
  IF v_attempt=3 THEN
   UPDATE cti.stix_ingestion_items SET status='failed',processed_at=greatest(clock_timestamp(),received_at) WHERE id=q.item_id AND status='queued';
   IF NOT FOUND THEN RAISE EXCEPTION 'exhaustion transition failed'; END IF;
   PERFORM cti.v2_finalize_ingest_page(q.item_id);
   INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('validate','exhausted',q.item_id,3);
   DELETE FROM cti.v2_ingest_work_leases WHERE item_id=q.item_id AND stage='validate';
   CONTINUE;
  END IF;
  v_attempt:=coalesce(v_attempt,0)+1;
  v_token:=gen_random_uuid(); v_exp:=clock_timestamp()+make_interval(secs=>p_seconds);
  INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at,claim_count,claimed_at) VALUES(q.item_id,'validate',v_token,v_exp,v_attempt,clock_timestamp())
  ON CONFLICT(item_id,stage) DO UPDATE SET token=EXCLUDED.token,expires_at=EXCLUDED.expires_at,claim_count=EXCLUDED.claim_count,claimed_at=EXCLUDED.claimed_at;
  INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('validate',CASE WHEN v_attempt=1 THEN 'claimed' ELSE 'reclaimed' END,q.item_id,v_attempt);
  v_out:=v_out||jsonb_build_array(jsonb_build_object('item_id',q.item_id,'token',v_token,'expires_at',v_exp,'payload',q.payload));
 END LOOP;
 RETURN v_out;
END $$;
CREATE FUNCTION cti.v2_renew_validation(p_item bigint,p_token uuid,p_seconds integer) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_exp timestamptz; v_attempt integer; v_now timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid renewal' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM cti.v2_validator_candidates(p_item,1) WHERE item_id=p_item) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 UPDATE cti.v2_ingest_work_leases SET expires_at=least(claimed_at+interval '900 seconds',greatest(expires_at,v_now+make_interval(secs=>p_seconds)))
 WHERE item_id=p_item AND stage='validate' AND token=p_token AND expires_at>v_now AND claimed_at+interval '900 seconds'>v_now
 RETURNING expires_at,claim_count INTO v_exp,v_attempt;
 IF NOT FOUND THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('validate','renewed',p_item,v_attempt);
 RETURN v_exp;
END $$;
ALTER FUNCTION cti.v2_renew_validation(bigint,uuid,integer) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_renew_validation(bigint,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_renew_validation(bigint,uuid,integer) TO cti_stix_validator_service;
CREATE OR REPLACE FUNCTION cti.v2_finish_validation(p_item bigint,p_token uuid,p_payload jsonb,p_valid boolean,p_issues jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_result jsonb; v_attempt integer;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='validate' AND token=p_token AND expires_at>clock_timestamp()) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 IF p_valid IS NULL OR p_issues IS NULL OR jsonb_typeof(p_issues)<>'array' THEN RAISE EXCEPTION 'invalid validation result' USING ERRCODE='22023'; END IF;
 -- Strict import policy: warnings as well as errors require review; reject, do not strand.
 v_result:=cti.v2_submit_validation(p_item,p_payload,p_valid AND p_issues='[]'::jsonb,p_issues);
 PERFORM cti.v2_finalize_ingest_page(p_item);
 SELECT claim_count INTO STRICT v_attempt FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='validate' AND token=p_token;
 INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('validate',v_result->>'status',p_item,v_attempt);
 DELETE FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='validate' AND token=p_token;
 RETURN v_result;
END $$;
CREATE POLICY v2_import_exhausted ON cti.stix_ingestion_items FOR UPDATE TO cti_v2_importer_rpc_owner
 USING(status='validated' AND EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=stix_ingestion_items.id AND l.stage='import' AND l.claim_count=3 AND l.expires_at<=clock_timestamp()))
 WITH CHECK(status='failed' AND imported_version_id IS NULL AND conflict_id IS NULL AND EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=stix_ingestion_items.id AND l.stage='import' AND l.claim_count=3 AND l.expires_at<=clock_timestamp()));
CREATE OR REPLACE FUNCTION cti.v2_claim_import(p_limit integer,p_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE q record; v_token uuid; v_exp timestamptz; v_out jsonb:='[]'::jsonb; v_now timestamptz; v_attempt integer;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid claim' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 FOR q IN SELECT a.* FROM cti.v2_import_candidates(NULL,2147483647) a
 WHERE NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases l WHERE l.item_id=a.item_id AND l.stage='import' AND l.expires_at>v_now)
 ORDER BY a.item_id LIMIT p_limit LOOP
  SELECT claim_count INTO v_attempt FROM cti.v2_ingest_work_leases WHERE item_id=q.item_id AND stage='import';
  IF v_attempt=3 THEN
   UPDATE cti.stix_ingestion_items SET status='failed',processed_at=greatest(clock_timestamp(),received_at) WHERE id=q.item_id AND status='validated';
   IF NOT FOUND THEN RAISE EXCEPTION 'exhaustion transition failed'; END IF;
   PERFORM cti.v2_finalize_ingest_page(q.item_id);
   INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('import','exhausted',q.item_id,3);
   DELETE FROM cti.v2_ingest_work_leases WHERE item_id=q.item_id AND stage='import';
   CONTINUE;
  END IF;
  v_attempt:=coalesce(v_attempt,0)+1;
  v_token:=gen_random_uuid(); v_exp:=clock_timestamp()+make_interval(secs=>p_seconds);
  INSERT INTO cti.v2_ingest_work_leases(item_id,stage,token,expires_at,claim_count,claimed_at) VALUES(q.item_id,'import',v_token,v_exp,v_attempt,clock_timestamp())
  ON CONFLICT(item_id,stage) DO UPDATE SET token=EXCLUDED.token,expires_at=EXCLUDED.expires_at,claim_count=EXCLUDED.claim_count,claimed_at=EXCLUDED.claimed_at;
  INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('import',CASE WHEN v_attempt=1 THEN 'claimed' ELSE 'reclaimed' END,q.item_id,v_attempt);
  v_out:=v_out||jsonb_build_array(jsonb_build_object('item_id',q.item_id,'token',v_token,'expires_at',v_exp));
 END LOOP;
 RETURN v_out;
END $$;
CREATE FUNCTION cti.v2_renew_import(p_item bigint,p_token uuid,p_seconds integer) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_exp timestamptz; v_attempt integer; v_now timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_seconds IS NULL OR p_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION 'invalid renewal' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1); v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM cti.v2_import_candidates(p_item,1) WHERE item_id=p_item) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 UPDATE cti.v2_ingest_work_leases SET expires_at=least(claimed_at+interval '900 seconds',greatest(expires_at,v_now+make_interval(secs=>p_seconds)))
 WHERE item_id=p_item AND stage='import' AND token=p_token AND expires_at>v_now AND claimed_at+interval '900 seconds'>v_now
 RETURNING expires_at,claim_count INTO v_exp,v_attempt;
 IF NOT FOUND THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('import','renewed',p_item,v_attempt);
 RETURN v_exp;
END $$;
ALTER FUNCTION cti.v2_renew_import(bigint,uuid,integer) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_renew_import(bigint,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_renew_import(bigint,uuid,integer) TO cti_v2_import_service;
CREATE OR REPLACE FUNCTION cti.v2_finish_import(p_item bigint,p_token uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_result jsonb; v_attempt integer;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS(SELECT 1 FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='import' AND token=p_token AND expires_at>clock_timestamp()) THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 v_result:=cti.v2_import_item(p_item);
 PERFORM cti.v2_finalize_ingest_page(p_item);
 SELECT claim_count INTO STRICT v_attempt FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='import' AND token=p_token;
 INSERT INTO cti.v2_ingest_service_events(stage,event,item_id,claim_count) VALUES('import',v_result->>'status',p_item,v_attempt);
 DELETE FROM cti.v2_ingest_work_leases WHERE item_id=p_item AND stage='import' AND token=p_token;
 RETURN v_result;
END $$;
