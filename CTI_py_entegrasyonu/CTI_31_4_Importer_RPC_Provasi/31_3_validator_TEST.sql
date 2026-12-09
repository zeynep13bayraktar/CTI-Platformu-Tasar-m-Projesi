-- Isolated candidate only; 31.2 collector must already be installed.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
    OR current_setting('port') <> '55432' OR current_user <> 'postgres'
 THEN RAISE EXCEPTION 'isolated test target required'; END IF;
END $$;
GRANT SELECT (id,owner_organization_id,source_type,base_url,enabled,redistribution_allowed) ON cti.data_sources TO cti_validation_function_owner;
GRANT SELECT (id,is_active,v2_platform_owner) ON cti.organizations TO cti_validation_function_owner;
GRANT SELECT (id,source_id,status) ON cti.collection_runs TO cti_validation_function_owner;
GRANT SELECT (id,source_id,run_id,external_key,content_hash,raw_payload) ON cti.raw_documents TO cti_validation_function_owner;
CREATE POLICY v2_validator_source_read ON cti.data_sources FOR SELECT TO cti_validation_function_owner USING (id=1);
CREATE POLICY v2_validator_org_read ON cti.organizations FOR SELECT TO cti_validation_function_owner USING (is_active AND v2_platform_owner);
CREATE POLICY v2_validator_run_read ON cti.collection_runs FOR SELECT TO cti_validation_function_owner USING (source_id=1 AND status='pending');
CREATE POLICY v2_validator_raw_read ON cti.raw_documents FOR SELECT TO cti_validation_function_owner USING (source_id=1 AND external_key='v2.taxii.page.sha256:'||content_hash);
CREATE FUNCTION cti.v2_validator_candidates(p_item_id bigint,p_limit integer)
RETURNS TABLE(item_id bigint,payload jsonb)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $$
 SELECT i.id,i.candidate_payload
 FROM cti.stix_ingestion_items i
 JOIN cti.raw_documents d ON d.id=i.document_id
 JOIN cti.collection_runs r ON r.id=d.run_id AND r.source_id=d.source_id
 JOIN cti.data_sources s ON s.id=d.source_id
 JOIN cti.organizations o ON o.id=s.owner_organization_id
 WHERE i.status='queued' AND (p_item_id IS NULL OR i.id=p_item_id)
   AND s.id=1 AND s.enabled AND s.source_type='taxii'
   AND s.base_url='https://attack-taxii.mitre.org/api/v21/' AND NOT s.redistribution_allowed
   AND o.is_active AND o.v2_platform_owner AND r.status='pending'
   AND d.external_key='v2.taxii.page.sha256:'||d.content_hash
   AND d.raw_payload->'objects'->i.item_index=i.candidate_payload
 ORDER BY i.id LIMIT p_limit;
$$;
ALTER FUNCTION cti.v2_validator_candidates(bigint,integer) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_validator_candidates(bigint,integer) FROM PUBLIC;
CREATE FUNCTION cti.v2_list_validation_queue(p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
  RAISE EXCEPTION 'invalid validation request' USING ERRCODE='22023';
 END IF;
 RETURN COALESCE((SELECT jsonb_agg(jsonb_build_object('item_id',q.item_id,'payload',q.payload) ORDER BY q.item_id)
  FROM cti.v2_validator_candidates(NULL,p_limit) q),'[]'::jsonb);
END $$;
ALTER FUNCTION cti.v2_list_validation_queue(integer) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_list_validation_queue(integer) FROM PUBLIC;
CREATE FUNCTION cti.v2_submit_validation(p_item_id bigint,p_expected_payload jsonb,p_is_valid boolean,p_issues jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_item_id IS NULL THEN
  RAISE EXCEPTION 'invalid validation request' USING ERRCODE='22023';
 END IF;
 IF p_issues IS NULL OR jsonb_typeof(p_issues) IS DISTINCT FROM 'array' OR octet_length(p_issues::text)>262144 THEN
  RAISE EXCEPTION 'invalid validation issues' USING ERRCODE='22023';
 END IF;
 -- Same cooperative gate as collector; administrator disable race not covered by this candidate.
 PERFORM pg_advisory_xact_lock(3102,1);
 IF NOT EXISTS(SELECT 1 FROM cti.v2_validator_candidates(p_item_id,1)) THEN
  RAISE EXCEPTION 'item not eligible' USING ERRCODE='42501';
 END IF;
 RETURN cti.submit_stix_validation(p_item_id,p_expected_payload,p_is_valid,p_issues);
END $$;
ALTER FUNCTION cti.v2_submit_validation(bigint,jsonb,boolean,jsonb) OWNER TO cti_validation_function_owner;
REVOKE ALL ON FUNCTION cti.v2_submit_validation(bigint,jsonb,boolean,jsonb) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION cti.submit_stix_validation(bigint,jsonb,boolean,jsonb) FROM cti_stix_validator_service;
GRANT EXECUTE ON FUNCTION cti.v2_list_validation_queue(integer),cti.v2_submit_validation(bigint,jsonb,boolean,jsonb) TO cti_stix_validator_service;
