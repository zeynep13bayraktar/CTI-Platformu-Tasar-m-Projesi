-- Isolated candidate; not a production migration. Install 31.2 and 31.3 first.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
    OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
CREATE ROLE cti_v2_importer_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE cti_v2_import_service NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA cti TO cti_v2_importer_rpc_owner,cti_v2_import_service;
GRANT SELECT (id,owner_organization_id,source_type,base_url,enabled,redistribution_allowed) ON cti.data_sources TO cti_v2_importer_rpc_owner;
GRANT SELECT (id,is_active,v2_platform_owner) ON cti.organizations TO cti_v2_importer_rpc_owner;
GRANT SELECT (id,source_id,status) ON cti.collection_runs TO cti_v2_importer_rpc_owner;
GRANT SELECT (id,source_id,run_id,external_key,original_url,content_hash,raw_payload,raw_text) ON cti.raw_documents TO cti_v2_importer_rpc_owner;
GRANT SELECT, UPDATE (status,imported_version_id,conflict_id,processed_at,attempts) ON cti.stix_ingestion_items TO cti_v2_importer_rpc_owner;
-- Internal owner needs collision detection across IDs, including hidden/orphan versions.
-- No login/membership, no direct service access, no public payload-returning interface.
GRANT SELECT (stix_id,object_type), INSERT (stix_id,object_type) ON cti.stix_objects TO cti_v2_importer_rpc_owner;
GRANT SELECT (version_id,stix_id,payload), INSERT (stix_id,object_type,payload,stix_created,stix_modified) ON cti.stix_object_versions TO cti_v2_importer_rpc_owner;
GRANT SELECT (version_id,owner_organization_id,visibility,redistribution_allowed,embargo_until), INSERT (version_id,owner_organization_id,visibility,redistribution_allowed,embargo_until) ON cti.object_access_policies TO cti_v2_importer_rpc_owner;
GRANT SELECT (version_id,document_id,extraction_method), INSERT (version_id,document_id,extraction_method) ON cti.object_sources TO cti_v2_importer_rpc_owner;
GRANT SELECT (id,document_id), INSERT (existing_version_id,stix_id,incoming_payload,document_id) ON cti.stix_version_conflicts TO cti_v2_importer_rpc_owner;
GRANT INSERT (version_id,relationship_type,source_ref,target_ref) ON cti.relationship_index TO cti_v2_importer_rpc_owner;
GRANT INSERT (version_id,observable_type,primary_value,normalized_value) ON cti.observable_index TO cti_v2_importer_rpc_owner;
GRANT INSERT (version_id,field_name,item_index,referenced_stix_id) ON cti.reference_index TO cti_v2_importer_rpc_owner;
GRANT SELECT (version_id,marking_ref), INSERT (version_id,marking_ref) ON cti.object_markings TO cti_v2_importer_rpc_owner;
GRANT INSERT (version_id,item_index,source_name,external_id,url,description) ON cti.external_references TO cti_v2_importer_rpc_owner;
GRANT INSERT (version_id,entry_index,selector_index,selector,marking_ref,lang) ON cti.granular_markings_index TO cti_v2_importer_rpc_owner;
GRANT USAGE ON SEQUENCE cti.stix_object_versions_version_id_seq,cti.object_sources_id_seq,cti.stix_version_conflicts_id_seq,cti.external_references_id_seq TO cti_v2_importer_rpc_owner;
CREATE POLICY v2_importer_source_read ON cti.data_sources FOR SELECT TO cti_v2_importer_rpc_owner USING (id=1);
CREATE POLICY v2_importer_org_read ON cti.organizations FOR SELECT TO cti_v2_importer_rpc_owner USING (is_active AND v2_platform_owner);
CREATE POLICY v2_importer_run_read ON cti.collection_runs FOR SELECT TO cti_v2_importer_rpc_owner USING (source_id=1 AND status='pending');
CREATE POLICY v2_importer_raw_read ON cti.raw_documents FOR SELECT TO cti_v2_importer_rpc_owner USING (source_id=1 AND external_key='v2.taxii.page.sha256:'||content_hash);
CREATE POLICY v2_importer_queue_read ON cti.stix_ingestion_items FOR SELECT TO cti_v2_importer_rpc_owner USING (EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_queue_update ON cti.stix_ingestion_items FOR UPDATE TO cti_v2_importer_rpc_owner
 USING (status='validated' AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id))
 WITH CHECK (status IN ('imported','duplicate','conflict') AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_object_read ON cti.stix_objects FOR SELECT TO cti_v2_importer_rpc_owner USING (true);
CREATE POLICY v2_importer_version_read ON cti.stix_object_versions FOR SELECT TO cti_v2_importer_rpc_owner USING (true);
CREATE POLICY v2_importer_access_read ON cti.object_access_policies FOR SELECT TO cti_v2_importer_rpc_owner USING (true);
CREATE POLICY v2_importer_object_insert ON cti.stix_objects FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_version_insert ON cti.stix_object_versions FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_access_insert ON cti.object_access_policies FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (visibility='private' AND NOT redistribution_allowed AND embargo_until IS NULL AND EXISTS(SELECT 1 FROM cti.organizations o WHERE o.id=owner_organization_id AND o.is_active AND o.v2_platform_owner));
CREATE POLICY v2_importer_provenance_read ON cti.object_sources FOR SELECT TO cti_v2_importer_rpc_owner USING (EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_provenance_insert ON cti.object_sources FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (extraction_method='validated_stix_import' AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_conflict_read ON cti.stix_version_conflicts FOR SELECT TO cti_v2_importer_rpc_owner USING (EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_conflict_insert ON cti.stix_version_conflicts FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (status='open' AND EXISTS(SELECT 1 FROM cti.raw_documents d WHERE d.id=document_id));
CREATE POLICY v2_importer_index_insert ON cti.relationship_index FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_index_insert ON cti.observable_index FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_index_insert ON cti.reference_index FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_index_insert ON cti.object_markings FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_marking_read ON cti.object_markings FOR SELECT TO cti_v2_importer_rpc_owner USING (true);
CREATE POLICY v2_importer_index_insert ON cti.external_references FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
CREATE POLICY v2_importer_index_insert ON cti.granular_markings_index FOR INSERT TO cti_v2_importer_rpc_owner WITH CHECK (true);
GRANT EXECUTE ON FUNCTION cti.import_validated_stix_item(bigint) TO cti_v2_importer_rpc_owner;
CREATE FUNCTION cti.v2_import_candidates(p_item_id bigint,p_limit integer)
RETURNS TABLE(item_id bigint,stix_id text,owner_id bigint)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $$
 SELECT i.id,i.candidate_payload->>'id',s.owner_organization_id
 FROM cti.stix_ingestion_items i
 JOIN cti.raw_documents d ON d.id=i.document_id
 JOIN cti.collection_runs r ON r.id=d.run_id AND r.source_id=d.source_id
 JOIN cti.data_sources s ON s.id=d.source_id
 JOIN cti.organizations o ON o.id=s.owner_organization_id
 WHERE i.status='validated' AND i.validated_at IS NOT NULL AND i.processed_at IS NULL
 AND i.imported_version_id IS NULL AND i.conflict_id IS NULL
 AND i.validation_issues='[]'::jsonb
 AND (p_item_id IS NULL OR i.id=p_item_id)
 AND s.id=1 AND s.enabled AND s.source_type='taxii'
 AND s.base_url='https://attack-taxii.mitre.org/api/v21/' AND NOT s.redistribution_allowed
 AND o.is_active AND o.v2_platform_owner AND r.status='pending'
 AND d.external_key='v2.taxii.page.sha256:'||d.content_hash
 AND d.original_url='https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/'
 AND d.raw_payload->'objects'->i.item_index=i.candidate_payload
 AND i.stix_id_hint=i.candidate_payload->>'id' AND i.object_type_hint=i.candidate_payload->>'type'
 ORDER BY i.id LIMIT p_limit;
$$;
ALTER FUNCTION cti.v2_import_candidates(bigint,integer) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_import_candidates(bigint,integer) FROM PUBLIC;
CREATE FUNCTION cti.v2_list_import_queue(p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
  RAISE EXCEPTION 'invalid import request' USING ERRCODE='22023'; END IF;
 RETURN COALESCE((SELECT jsonb_agg(q.item_id ORDER BY q.item_id) FROM cti.v2_import_candidates(NULL,p_limit) q),'[]'::jsonb);
END $$;
ALTER FUNCTION cti.v2_list_import_queue(integer) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_list_import_queue(integer) FROM PUBLIC;
CREATE FUNCTION cti.v2_import_item(p_item_id bigint) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
DECLARE v_id text; v_owner bigint; v_raw text; v_hash text; v_payload jsonb; v_result jsonb;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_item_id IS NULL THEN
  RAISE EXCEPTION 'invalid import request' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(3102,1);
 SELECT q.stix_id,q.owner_id INTO v_id,v_owner FROM cti.v2_import_candidates(p_item_id,1) q;
 IF NOT FOUND THEN RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 SELECT d.raw_text,d.content_hash,d.raw_payload INTO v_raw,v_hash,v_payload
 FROM cti.raw_documents d JOIN cti.stix_ingestion_items i ON i.document_id=d.id WHERE i.id=p_item_id;
 IF v_raw IS NULL OR encode(sha256(convert_to(v_raw,'UTF8')),'hex') IS DISTINCT FROM v_hash
 OR NOT (v_raw IS JSON OBJECT WITH UNIQUE KEYS) OR v_raw::jsonb IS DISTINCT FROM v_payload THEN
  RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 -- Same ID lock as the original import; no cross-tenant/private-orphan merges.
 PERFORM pg_advisory_xact_lock(hashtextextended(v_id,0));
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p ON p.version_id=v.version_id
 WHERE v.stix_id=v_id AND (p.owner_organization_id IS DISTINCT FROM v_owner OR p.visibility IS DISTINCT FROM 'private'
 OR p.redistribution_allowed IS DISTINCT FROM false OR p.embargo_until IS NOT NULL))
 OR (EXISTS(SELECT 1 FROM cti.stix_objects o WHERE o.stix_id=v_id) AND NOT EXISTS(SELECT 1 FROM cti.stix_object_versions v WHERE v.stix_id=v_id)) THEN
  RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501'; END IF;
 -- Reuse unmodified invoker function with non-superuser owner privileges.
 v_result:=cti.import_validated_stix_item(p_item_id);
 IF v_result->>'status' NOT IN ('imported','duplicate','conflict') OR v_result->>'status' IS NULL THEN
  RAISE EXCEPTION 'unexpected import outcome'; END IF;
 -- Return only the outcome, not database IDs or foreign payloads.
 RETURN jsonb_build_object('status',v_result->>'status');
END $$;
ALTER FUNCTION cti.v2_import_item(bigint) OWNER TO cti_v2_importer_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_import_item(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_list_import_queue(integer),cti.v2_import_item(bigint) TO cti_v2_import_service;
