-- Candidate only; apply in disposable cluster. No real role LOGIN or source activation.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
    OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
CREATE ROLE cti_v2_collector_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA cti TO cti_v2_collector_rpc_owner, cti_ingest_service;
GRANT SELECT (id,owner_organization_id,source_type,base_url,enabled,redistribution_allowed) ON cti.data_sources TO cti_v2_collector_rpc_owner;
GRANT SELECT (id,is_active,v2_platform_owner) ON cti.organizations TO cti_v2_collector_rpc_owner;
GRANT INSERT (source_id,status,fetched_count,processed_count), SELECT (id,source_id) ON cti.collection_runs TO cti_v2_collector_rpc_owner;
GRANT INSERT (source_id,run_id,external_key,original_url,raw_payload,raw_text,content_hash), SELECT (id,source_id,run_id,external_key,raw_payload,raw_text,content_hash) ON cti.raw_documents TO cti_v2_collector_rpc_owner;
GRANT INSERT (document_id,item_index,candidate_payload,status) ON cti.stix_ingestion_items TO cti_v2_collector_rpc_owner;
GRANT USAGE ON SEQUENCE cti.collection_runs_id_seq,cti.raw_documents_id_seq,cti.stix_ingestion_items_id_seq TO cti_v2_collector_rpc_owner;
CREATE POLICY v2_collector_source_read ON cti.data_sources FOR SELECT TO cti_v2_collector_rpc_owner USING (id=1);
CREATE POLICY v2_collector_org_read ON cti.organizations FOR SELECT TO cti_v2_collector_rpc_owner USING (v2_platform_owner AND is_active);
CREATE POLICY v2_collector_run_read ON cti.collection_runs FOR SELECT TO cti_v2_collector_rpc_owner USING (source_id=1);
CREATE POLICY v2_collector_run_insert ON cti.collection_runs FOR INSERT TO cti_v2_collector_rpc_owner WITH CHECK (source_id=1 AND status='pending' AND fetched_count BETWEEN 1 AND 100 AND processed_count=0 AND finished_at IS NULL AND error_message IS NULL);
CREATE POLICY v2_collector_raw_read ON cti.raw_documents FOR SELECT TO cti_v2_collector_rpc_owner USING (source_id=1 AND left(external_key,21)='v2.taxii.page.sha256:');
CREATE POLICY v2_collector_raw_insert ON cti.raw_documents FOR INSERT TO cti_v2_collector_rpc_owner WITH CHECK (source_id=1 AND run_id IS NOT NULL AND raw_text IS NOT NULL AND raw_payload IS NOT NULL AND content_hash IS NOT NULL AND external_key='v2.taxii.page.sha256:'||content_hash);
CREATE POLICY v2_collector_queue_insert ON cti.stix_ingestion_items FOR INSERT TO cti_v2_collector_rpc_owner WITH CHECK (
 status='queued' AND candidate_payload IS NOT NULL AND imported_version_id IS NULL AND conflict_id IS NULL AND validated_at IS NULL AND processed_at IS NULL AND attempts=0 AND validation_issues='[]'::jsonb
 AND EXISTS (SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id AND d.source_id=1 AND d.raw_payload->'objects'->item_index=candidate_payload));
CREATE FUNCTION cti.v2_collect_taxii_page(p_raw text) RETURNS jsonb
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
   RETURN jsonb_build_object('status','already_queued','document_id',v_doc,'run_id',v_run,'count',v_n,'sha256',v_hash);
 END IF;
 INSERT INTO cti.collection_runs(source_id,status,fetched_count,processed_count) VALUES(1,'pending',v_n,0) RETURNING id INTO v_run;
 INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,raw_payload,raw_text,content_hash)
 VALUES(1,v_run,v_key,'https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/',v_env,p_raw,v_hash) RETURNING id INTO v_doc;
 INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status)
 SELECT v_doc,(n-1)::integer,obj,'queued' FROM jsonb_array_elements(v_env->'objects') WITH ORDINALITY AS a(obj,n);
 RETURN jsonb_build_object('status','queued','document_id',v_doc,'run_id',v_run,'count',v_n,'sha256',v_hash);
END $$;
ALTER FUNCTION cti.v2_collect_taxii_page(text) OWNER TO cti_v2_collector_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_collect_taxii_page(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_collect_taxii_page(text) TO cti_ingest_service;
