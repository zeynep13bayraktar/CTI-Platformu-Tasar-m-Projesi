-- Test-only; requires 29.1 in the same rollback-only transaction.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_revoke_org_grant(bigint,bigint,uuid)') IS NULL THEN
  RAISE EXCEPTION 'Test DB / 29.1 required';
 END IF;
END $guard$;
CREATE ROLE cti_v2_publish_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_publish_rpc_owner;
GRANT SELECT ON cti.object_access_policies,cti.organization_object_grants,cti.v2_object_restrictions,cti.v2_common_intel_approvals,cti.stix_object_versions TO cti_v2_publish_rpc_owner;
GRANT SELECT (version_id,document_id) ON cti.object_sources TO cti_v2_publish_rpc_owner;
GRANT SELECT (id,source_id) ON cti.raw_documents TO cti_v2_publish_rpc_owner;
GRANT SELECT (id,owner_organization_id,redistribution_allowed,license_info) ON cti.data_sources TO cti_v2_publish_rpc_owner;
GRANT SELECT (existing_version_id,status) ON cti.stix_version_conflicts TO cti_v2_publish_rpc_owner;
GRANT UPDATE (visibility) ON cti.object_access_policies TO cti_v2_publish_rpc_owner;
GRANT INSERT, UPDATE ON cti.v2_common_intel_approvals TO cti_v2_publish_rpc_owner;
GRANT INSERT (actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_publish_rpc_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_publish_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_permission(bigint,bigint,text),cti.v2_marking_allowed(bigint,bigint,bigint,boolean),cti.stix_cross_org_marking_safe(bigint) TO cti_v2_publish_rpc_owner;
DO $pol$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['object_access_policies','organization_object_grants','v2_object_restrictions','v2_common_intel_approvals','stix_object_versions','object_sources','raw_documents','data_sources','stix_version_conflicts'] LOOP
  EXECUTE format('CREATE POLICY v2_publish_rpc_internal_read ON cti.%I FOR SELECT TO cti_v2_publish_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_publish_rpc_policy_update ON cti.object_access_policies FOR UPDATE TO cti_v2_publish_rpc_owner USING (true) WITH CHECK (visibility IN ('public','private') AND NOT redistribution_allowed);
CREATE POLICY v2_publish_rpc_approval_insert ON cti.v2_common_intel_approvals FOR INSERT TO cti_v2_publish_rpc_owner WITH CHECK (status='approved');
CREATE POLICY v2_publish_rpc_approval_update ON cti.v2_common_intel_approvals FOR UPDATE TO cti_v2_publish_rpc_owner USING (true) WITH CHECK (status IN ('approved','revoked'));
CREATE POLICY v2_publish_rpc_audit_insert ON cti.audit_logs FOR INSERT TO cti_v2_publish_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('stix.object.publish','stix.object.publish.revoke'));

CREATE FUNCTION cti.v2_publish_common(p_version bigint,p_source_evidence text,p_license_evidence text,p_marking_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_embargo timestamptz; v_external boolean; v_now timestamptz:=clock_timestamp();
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_request IS NULL
 OR nullif(btrim(p_source_evidence),'') IS NULL OR length(p_source_evidence)>4000
 OR nullif(btrim(p_license_evidence),'') IS NULL OR length(p_license_evidence)>4000
 OR nullif(btrim(p_marking_evidence),'') IS NULL OR length(p_marking_evidence)>4000 THEN
  RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 SELECT owner_organization_id,visibility,embargo_until,redistribution_allowed INTO v_owner,v_visibility,v_embargo,v_external
 FROM cti.object_access_policies WHERE version_id=p_version FOR UPDATE;
 IF NOT FOUND OR v_visibility NOT IN ('private','organization','public') OR v_external IS DISTINCT FROM FALSE
 OR (v_embargo IS NOT NULL AND v_embargo>v_now)
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.publish') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.read') IS DISTINCT FROM TRUE
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id=p_version)
 OR EXISTS(SELECT 1 FROM cti.v2_object_restrictions WHERE version_id=p_version AND enabled IS TRUE)
 OR EXISTS(SELECT 1 FROM cti.v2_common_intel_approvals WHERE version_id=p_version AND status='approved')
 OR cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE
 OR cti.v2_marking_allowed(p_version,v_actor,v_owner,true) IS DISTINCT FROM TRUE
 OR EXISTS(SELECT 1 FROM cti.stix_version_conflicts WHERE existing_version_id=p_version AND status IN ('open','reviewing'))
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions v WHERE v.version_id=p_version AND (NOT (v.payload ? 'revoked') OR v.payload->'revoked'='false'::jsonb))
 OR NOT EXISTS(SELECT 1 FROM cti.object_sources os JOIN cti.raw_documents rd ON rd.id=os.document_id JOIN cti.data_sources ds ON ds.id=rd.source_id WHERE os.version_id=p_version AND ds.owner_organization_id=v_owner)
 OR EXISTS(SELECT 1 FROM cti.object_sources os JOIN cti.raw_documents rd ON rd.id=os.document_id JOIN cti.data_sources ds ON ds.id=rd.source_id WHERE os.version_id=p_version AND (ds.owner_organization_id IS DISTINCT FROM v_owner OR ds.redistribution_allowed IS DISTINCT FROM TRUE OR nullif(btrim(ds.license_info),'') IS NULL)) THEN
  RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_common_intel_approvals(version_id,status,reviewer_id,license_evidence,source_reviewed,markings_reviewed,approved_at,revoked_at)
 VALUES(p_version,'approved',v_actor,p_license_evidence,true,true,v_now,NULL)
 ON CONFLICT(version_id) DO UPDATE SET status='approved',reviewer_id=excluded.reviewer_id,license_evidence=excluded.license_evidence,source_reviewed=true,markings_reviewed=true,approved_at=excluded.approved_at,revoked_at=NULL;
 UPDATE cti.object_access_policies SET visibility='public' WHERE version_id=p_version;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.publish','stix_version',p_version::text,'success',p_request,jsonb_build_object('source_evidence',p_source_evidence,'license_evidence',p_license_evidence,'marking_evidence',p_marking_evidence,'scope','internal_common_only'));
END $fn$;
ALTER FUNCTION cti.v2_publish_common(bigint,text,text,text,uuid) OWNER TO cti_v2_publish_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_publish_common(bigint,text,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_publish_common(bigint,text,text,text,uuid) TO cti_tenant_reader;

CREATE FUNCTION cti.v2_revoke_common(p_version bigint,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_external boolean;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 SELECT owner_organization_id,visibility,redistribution_allowed INTO v_owner,v_visibility,v_external FROM cti.object_access_policies WHERE version_id=p_version FOR UPDATE;
 IF NOT FOUND OR v_visibility<>'public' OR v_external IS DISTINCT FROM FALSE OR cti.v2_has_permission(v_actor,v_owner,'stix.object.publish') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 UPDATE cti.v2_common_intel_approvals SET status='revoked',revoked_at=clock_timestamp() WHERE version_id=p_version AND status='approved';
 IF NOT FOUND THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 UPDATE cti.object_access_policies SET visibility='private' WHERE version_id=p_version;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.publish.revoke','stix_version',p_version::text,'success',p_request,jsonb_build_object('reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_revoke_common(bigint,text,uuid) OWNER TO cti_v2_publish_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_revoke_common(bigint,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_revoke_common(bigint,text,uuid) TO cti_tenant_reader;
