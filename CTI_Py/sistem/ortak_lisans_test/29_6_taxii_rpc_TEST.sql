-- TEST ONLY. No external network operation. Requires 29.1-29.5B.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_manage_basic_group(bigint,bigint,text,bigint,text,text,uuid)') IS NULL THEN
 RAISE EXCEPTION 'Test DB and 29.5B required'; END IF;
END $guard$;
ALTER TABLE cti.taxii_release_decisions ADD COLUMN v2_review_request_id uuid;
-- 29.7B1: every new/changed grant gets a fresh, server-generated revision.
ALTER TABLE cti.organization_object_grants ADD COLUMN v2_grant_revision uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid();
ALTER TABLE cti.taxii_release_decisions ADD COLUMN v2_grant_revision uuid;
CREATE FUNCTION cti.v2_rotate_grant_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,cti,pg_temp AS $rev$
BEGIN
 NEW.v2_grant_revision := pg_catalog.gen_random_uuid();
 RETURN NEW;
END $rev$;
ALTER FUNCTION cti.v2_rotate_grant_revision() OWNER TO cti_v2_share_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_rotate_grant_revision() FROM PUBLIC;
CREATE TRIGGER v2_grant_revision_rotate BEFORE INSERT OR UPDATE ON cti.organization_object_grants
FOR EACH ROW EXECUTE FUNCTION cti.v2_rotate_grant_revision();
CREATE ROLE cti_v2_taxii_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_taxii_rpc_owner,cti_taxii_function_owner;
GRANT SELECT ON cti.taxii_release_decisions,cti.taxii_collections,cti.taxii_api_roots,cti.taxii_collection_objects,cti.collection_permissions,cti.object_access_policies,cti.organization_object_grants,cti.organizations,cti.stix_object_versions,cti.v2_object_restrictions,cti.object_sources,cti.raw_documents,cti.data_sources,cti.stix_version_conflicts,cti.marking_share_rules TO cti_v2_taxii_rpc_owner;
GRANT INSERT (collection_id,version_id,recipient_organization_id,decision,tlp_reviewed,granular_reviewed,source_license_reviewed,provenance_reviewed,approved_by_user_id,approved_at,expires_at,v2_review_request_id,v2_grant_revision), UPDATE (decision,tlp_reviewed,granular_reviewed,source_license_reviewed,provenance_reviewed,approved_by_user_id,approved_at,expires_at,v2_review_request_id,v2_grant_revision) ON cti.taxii_release_decisions TO cti_v2_taxii_rpc_owner;
GRANT USAGE ON SEQUENCE cti.taxii_release_decisions_id_seq,cti.audit_logs_id_seq TO cti_v2_taxii_rpc_owner;
GRANT INSERT (actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_taxii_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_permission(bigint,bigint,text),cti.v2_marking_allowed(bigint,bigint,bigint,boolean),cti.stix_cross_org_marking_safe(bigint) TO cti_v2_taxii_rpc_owner;
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['taxii_release_decisions','taxii_collections','taxii_api_roots','taxii_collection_objects','collection_permissions','object_access_policies','organization_object_grants','organizations','stix_object_versions','v2_object_restrictions','object_sources','raw_documents','data_sources','stix_version_conflicts','marking_share_rules'] LOOP
 EXECUTE format('CREATE POLICY v2_taxii_rpc_internal_read ON cti.%I FOR SELECT TO cti_v2_taxii_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_taxii_rpc_insert ON cti.taxii_release_decisions FOR INSERT TO cti_v2_taxii_rpc_owner WITH CHECK (decision='approved' AND tlp_audience_basis='unverified');
CREATE POLICY v2_taxii_rpc_update ON cti.taxii_release_decisions FOR UPDATE TO cti_v2_taxii_rpc_owner USING (tlp_audience_basis='unverified') WITH CHECK (decision IN ('approved','revoked') AND tlp_audience_basis='unverified');
CREATE POLICY v2_taxii_rpc_audit ON cti.audit_logs FOR INSERT TO cti_v2_taxii_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('taxii.export.approve','taxii.export.revoke'));
-- Internal gate; deliberately conservative first slice. The live caller must separately authenticate the recipient.
CREATE FUNCTION cti.v2_taxii_release_eligible(p_collection uuid,p_version bigint,p_recipient bigint,p_reviewer bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS (
 SELECT 1 FROM cti.taxii_collections col JOIN cti.taxii_api_roots root ON root.id=col.api_root_id
 JOIN cti.object_access_policies p ON p.owner_organization_id=col.owner_organization_id AND p.version_id=p_version
 JOIN cti.stix_object_versions v ON v.version_id=p.version_id
 JOIN cti.organizations recipient ON recipient.id=p_recipient AND recipient.is_active
 WHERE col.id=p_collection AND col.enabled AND root.enabled AND p_recipient<>p.owner_organization_id
 AND p.visibility='shared' AND p.redistribution_allowed IS TRUE
 AND (p.embargo_until IS NULL OR p.embargo_until<=statement_timestamp())
 AND cti.v2_has_permission(p_reviewer,p.owner_organization_id,'taxii.export.approve')
 AND cti.v2_has_permission(p_reviewer,p.owner_organization_id,'stix.object.read')
 AND cti.v2_has_permission(p_reviewer,p.owner_organization_id,'taxii.collection.read')
 AND cti.stix_cross_org_marking_safe(p_version)
 AND cti.v2_marking_allowed(p_version,p_reviewer,p.owner_organization_id,true)
 AND (NOT (v.payload ? 'granular_markings') OR v.payload->'granular_markings'='[]'::jsonb)
 AND NOT EXISTS(SELECT 1 FROM cti.v2_object_restrictions r WHERE r.version_id=p_version AND r.enabled)
 AND EXISTS(SELECT 1 FROM cti.organization_object_grants g WHERE g.version_id=p_version AND g.organization_id=p_recipient AND g.can_read AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp()))
 AND EXISTS(SELECT 1 FROM cti.taxii_collection_objects co WHERE co.collection_id=p_collection AND co.version_id=p_version AND co.removed_at IS NULL)
 AND EXISTS(SELECT 1 FROM cti.collection_permissions cp WHERE cp.collection_id=p_collection AND cp.organization_id=p_recipient AND cp.can_read)
 AND EXISTS(SELECT 1 FROM cti.object_sources os WHERE os.version_id=p_version)
 AND NOT EXISTS(SELECT 1 FROM cti.object_sources os JOIN cti.raw_documents rd ON rd.id=os.document_id JOIN cti.data_sources ds ON ds.id=rd.source_id WHERE os.version_id=p_version AND (ds.owner_organization_id IS DISTINCT FROM p.owner_organization_id OR ds.redistribution_allowed IS DISTINCT FROM TRUE OR nullif(btrim(ds.license_info),'') IS NULL))
 AND NOT EXISTS(SELECT 1 FROM cti.stix_version_conflicts cf WHERE cf.existing_version_id=p_version AND cf.status IN ('open','reviewing'))
 AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(v.payload->'object_marking_refs')='array' THEN v.payload->'object_marking_refs' ELSE '[]'::jsonb END) ref(value) LEFT JOIN cti.marking_share_rules ms ON ms.marking_ref=ref.value WHERE ms.tlp_label IS DISTINCT FROM 'TLP:CLEAR' OR ms.marking_kind IS DISTINCT FROM 'tlp' OR ms.cross_org_allowed IS DISTINCT FROM TRUE OR ms.reviewed_at IS NULL OR ms.reviewed_by_user_id IS NULL)
 )
$fn$;
ALTER FUNCTION cti.v2_taxii_release_eligible(uuid,bigint,bigint,bigint) OWNER TO cti_v2_taxii_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_taxii_release_eligible(uuid,bigint,bigint,bigint) FROM PUBLIC;
-- Replace legacy predicate rather than maintain two export decisions; rollback restores prior implementation.
CREATE OR REPLACE FUNCTION cti.is_taxii_export_candidate(p_collection_id uuid,p_version_id bigint,p_recipient_organization_id bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(SELECT 1 FROM cti.taxii_release_decisions d WHERE d.collection_id=p_collection_id AND d.version_id=p_version_id AND d.recipient_organization_id=p_recipient_organization_id AND d.decision='approved' AND d.v2_review_request_id IS NOT NULL AND EXISTS (SELECT 1 FROM cti.organization_object_grants g WHERE g.version_id=d.version_id AND g.organization_id=d.recipient_organization_id AND g.v2_grant_revision=d.v2_grant_revision) AND d.tlp_audience_basis='unverified' AND d.tlp_reviewed AND d.granular_reviewed AND d.source_license_reviewed AND d.provenance_reviewed AND d.approved_at IS NOT NULL AND d.approved_at<=statement_timestamp() AND d.expires_at IS NOT NULL AND d.expires_at>statement_timestamp() AND cti.v2_taxii_release_eligible(d.collection_id,d.version_id,d.recipient_organization_id,d.approved_by_user_id))
$fn$;
ALTER FUNCTION cti.is_taxii_export_candidate(uuid,bigint,bigint) OWNER TO cti_v2_taxii_rpc_owner;
REVOKE ALL ON FUNCTION cti.is_taxii_export_candidate(uuid,bigint,bigint) FROM PUBLIC,cti_tenant_reader;
GRANT EXECUTE ON FUNCTION cti.is_taxii_export_candidate(uuid,bigint,bigint) TO cti_taxii_function_owner;
CREATE FUNCTION cti.v2_approve_taxii_release(p_collection uuid,p_version bigint,p_recipient bigint,p_expires timestamptz,p_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_owner bigint; v_revision uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF v_actor IS NULL OR p_collection IS NULL OR p_version IS NULL OR p_recipient IS NULL OR p_request IS NULL OR nullif(btrim(p_evidence),'') IS NULL OR length(p_evidence)>4000 OR p_expires IS NULL OR p_expires<=v_now OR p_expires>v_now+interval '30 days' THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.taxii:'||p_version::text,0));
 SELECT g.v2_grant_revision INTO v_revision FROM cti.organization_object_grants g WHERE g.version_id=p_version AND g.organization_id=p_recipient AND cti.v2_taxii_release_eligible(p_collection,p_version,p_recipient,v_actor);
 IF NOT FOUND OR v_revision IS NULL THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 SELECT owner_organization_id INTO v_owner FROM cti.taxii_collections WHERE id=p_collection;
 INSERT INTO cti.taxii_release_decisions(collection_id,version_id,recipient_organization_id,decision,tlp_reviewed,granular_reviewed,source_license_reviewed,provenance_reviewed,approved_by_user_id,approved_at,expires_at,v2_review_request_id,v2_grant_revision)
 VALUES(p_collection,p_version,p_recipient,'approved',true,true,true,true,v_actor,v_now,p_expires,p_request,v_revision)
 ON CONFLICT(collection_id,version_id,recipient_organization_id) DO UPDATE SET decision='approved',tlp_reviewed=true,granular_reviewed=true,source_license_reviewed=true,provenance_reviewed=true,approved_by_user_id=excluded.approved_by_user_id,approved_at=excluded.approved_at,expires_at=excluded.expires_at,v2_review_request_id=excluded.v2_review_request_id,v2_grant_revision=excluded.v2_grant_revision
 WHERE (cti.taxii_release_decisions.decision IN ('pending','denied','revoked') OR cti.taxii_release_decisions.v2_review_request_id IS NULL OR cti.taxii_release_decisions.expires_at<=statement_timestamp() OR cti.taxii_release_decisions.v2_grant_revision IS DISTINCT FROM excluded.v2_grant_revision) AND cti.taxii_release_decisions.tlp_audience_basis='unverified';
 IF NOT FOUND THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(v_actor,v_owner,'taxii.export.approve','stix_version',p_version::text,'success',p_request,jsonb_build_object('collection_id',p_collection,'recipient_organization_id',p_recipient,'expires_at',p_expires,'review_evidence',p_evidence,'grant_revision',v_revision));
END $fn$;
ALTER FUNCTION cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamptz,text,uuid) OWNER TO cti_v2_taxii_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamptz,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamptz,text,uuid) TO cti_tenant_reader;
CREATE FUNCTION cti.v2_revoke_taxii_release(p_collection uuid,p_version bigint,p_recipient bigint,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_owner bigint;
BEGIN
 IF v_actor IS NULL OR p_collection IS NULL OR p_version IS NULL OR p_recipient IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.taxii:'||p_version::text,0));
 SELECT col.owner_organization_id INTO v_owner FROM cti.taxii_collections col JOIN cti.object_access_policies p ON p.owner_organization_id=col.owner_organization_id WHERE col.id=p_collection AND p.version_id=p_version;
 IF NOT FOUND OR cti.v2_has_permission(v_actor,v_owner,'taxii.export.approve') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 UPDATE cti.taxii_release_decisions SET decision='revoked' WHERE collection_id=p_collection AND version_id=p_version AND recipient_organization_id=p_recipient AND decision='approved' AND tlp_audience_basis='unverified';
 IF NOT FOUND THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(v_actor,v_owner,'taxii.export.revoke','stix_version',p_version::text,'success',p_request,jsonb_build_object('collection_id',p_collection,'recipient_organization_id',p_recipient,'reason',p_reason));
END $fn$;
ALTER FUNCTION cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid) OWNER TO cti_v2_taxii_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid) TO cti_tenant_reader;
