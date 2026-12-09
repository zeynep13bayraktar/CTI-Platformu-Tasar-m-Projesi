-- Isolated candidate, not a production migration. DBA-only evidence fixtures.
DO $guard$ BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper)
 OR (SELECT count(*) FROM pg_tables WHERE schemaname='cti')<>51
 OR to_regclass('cti.v2_operator_authorizations') IS NULL THEN
  RAISE EXCEPTION 'Disposable final v2 schema required'; END IF;
END $guard$;
ALTER TABLE cti.organizations ADD COLUMN v2_platform_owner boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX v2_one_platform_owner ON cti.organizations(v2_platform_owner) WHERE v2_platform_owner;
CREATE TABLE cti.v2_common_source_reviews (
 review_id uuid PRIMARY KEY,
 source_id bigint NOT NULL REFERENCES cti.data_sources(id) ON DELETE RESTRICT,
 owner_id bigint NOT NULL REFERENCES cti.organizations(id) ON DELETE RESTRICT,
 source_name text NOT NULL, source_type text NOT NULL, source_url text NOT NULL,
 license_label text NOT NULL CHECK(btrim(license_label)<>''),
 license_url text NOT NULL CHECK(btrim(license_url)<>''),
 license_text text NOT NULL CHECK(btrim(license_text)<>''),
 license_sha256 text NOT NULL CHECK(license_sha256=encode(sha256(convert_to(license_text,'UTF8')),'hex')),
 reviewed_markings jsonb NOT NULL CHECK(jsonb_typeof(reviewed_markings)='object'),
 reviewed_by bigint NOT NULL REFERENCES cti.users(id) ON DELETE RESTRICT,
 reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until) AND valid_until>reviewed_at),
 revoked_at timestamptz, revoke_reason text,
 CHECK((revoked_at IS NULL AND revoke_reason IS NULL) OR (revoked_at IS NOT NULL AND revoked_at>=reviewed_at AND nullif(btrim(revoke_reason),'') IS NOT NULL))
);
CREATE UNIQUE INDEX v2_one_current_common_review ON cti.v2_common_source_reviews(source_id) WHERE revoked_at IS NULL;
ALTER TABLE cti.v2_common_source_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_common_source_reviews FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_common_source_reviews FROM PUBLIC,cti_tenant_reader,cti_ingest_service,cti_stix_validator_service,cti_taxii_export_service;
GRANT SELECT ON cti.v2_common_source_reviews TO cti_security_function_owner;
CREATE POLICY v2_common_review_internal_read ON cti.v2_common_source_reviews FOR SELECT TO cti_security_function_owner USING(true);
ALTER TABLE cti.v2_common_intel_approvals ADD COLUMN source_review_id uuid REFERENCES cti.v2_common_source_reviews(review_id) ON DELETE RESTRICT;
-- The reference is immutable; revocation is one-way. No live approval/provisioning RPC in this candidate.
CREATE FUNCTION cti.v2_common_review_history_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
   AND (to_jsonb(OLD)-'revoked_at'-'revoke_reason')=(to_jsonb(NEW)-'revoked_at'-'revoke_reason') THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'Review history is append-only; only one-way revocation allowed' USING ERRCODE='42501';
END $fn$;
REVOKE ALL ON FUNCTION cti.v2_common_review_history_guard() FROM PUBLIC;
CREATE TRIGGER v2_common_review_history_guard BEFORE UPDATE OR DELETE ON cti.v2_common_source_reviews FOR EACH ROW EXECUTE FUNCTION cti.v2_common_review_history_guard();
CREATE TRIGGER v2_common_review_no_truncate BEFORE TRUNCATE ON cti.v2_common_source_reviews FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_common_review_history_guard();
-- Internal helpers can inspect only needed columns. Raw data remains hidden from tenant readers.
GRANT SELECT(id,name,source_type,base_url,license_info,owner_organization_id) ON cti.data_sources TO cti_security_function_owner;
GRANT SELECT(version_id,document_id,extraction_method) ON cti.object_sources TO cti_security_function_owner;
GRANT SELECT(id,source_id,raw_payload,raw_text,content_hash) ON cti.raw_documents TO cti_security_function_owner;
GRANT SELECT(document_id,item_index,imported_version_id,status,validated_at,candidate_payload) ON cti.stix_ingestion_items TO cti_security_function_owner;
GRANT SELECT(existing_version_id,status) ON cti.stix_version_conflicts TO cti_security_function_owner;
CREATE POLICY v2_common_conflict_internal_read ON cti.stix_version_conflicts FOR SELECT TO cti_security_function_owner USING(true);
GRANT SELECT(id,v2_platform_owner) ON cti.organizations TO cti_v2_publish_rpc_owner;
CREATE POLICY v2_common_platform_owner_read ON cti.organizations FOR SELECT TO cti_v2_publish_rpc_owner USING(true);
-- Current adapter: validated TAXII envelope provenance, exact reviewed statement marks,
-- no granular marks, no conflicting or revoked version, one reviewed source per version.
-- No external sharing function is changed. No tenant-callable helper.
CREATE FUNCTION cti.v2_platform_common_review(p_version bigint) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT r.review_id
 FROM cti.v2_common_source_reviews r
 JOIN cti.data_sources ds ON ds.id=r.source_id AND ds.owner_organization_id=r.owner_id
  AND ds.name=r.source_name AND ds.source_type=r.source_type AND ds.base_url=r.source_url
  AND ds.license_info=r.license_label
 JOIN cti.organizations o ON o.id=r.owner_id AND o.is_active AND o.v2_platform_owner
 JOIN cti.object_access_policies p ON p.owner_organization_id=o.id AND p.version_id=p_version
 JOIN cti.stix_object_versions v ON v.version_id=p.version_id
 WHERE current_setting('transaction_isolation')='read committed'
 AND r.revoked_at IS NULL AND r.reviewed_at<=statement_timestamp() AND r.valid_until>statement_timestamp()
 AND r.source_type='taxii' AND p.redistribution_allowed IS FALSE
 AND (p.embargo_until IS NULL OR p.embargo_until<=statement_timestamp())
 AND (NOT(v.payload?'revoked') OR v.payload->'revoked'='false'::jsonb)
 AND (NOT(v.payload?'granular_markings') OR v.payload->'granular_markings'='[]'::jsonb)
 AND (NOT(v.payload?'object_marking_refs') OR jsonb_typeof(v.payload->'object_marking_refs')='array')
 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v.payload->'object_marking_refs')='array' THEN v.payload->'object_marking_refs' ELSE '[]'::jsonb END) m(ref)
  WHERE jsonb_typeof(m.ref)<>'string' OR NOT COALESCE(
    (r.reviewed_markings->(m.ref#>>'{}')->>'id')=(m.ref#>>'{}')
    AND (r.reviewed_markings->(m.ref#>>'{}')->>'type')='marking-definition'
    AND (r.reviewed_markings->(m.ref#>>'{}')->>'spec_version')='2.1'
    AND (r.reviewed_markings->(m.ref#>>'{}')->>'definition_type')='statement'
    AND nullif(btrim(r.reviewed_markings->(m.ref#>>'{}')->'definition'->>'statement'),'') IS NOT NULL,false))
 AND NOT EXISTS(SELECT 1 FROM cti.stix_version_conflicts f WHERE f.existing_version_id=p_version AND f.status IN ('open','reviewing'))
 AND EXISTS(SELECT 1 FROM cti.object_sources os WHERE os.version_id=p_version)
 AND NOT EXISTS(SELECT 1 FROM cti.object_sources os WHERE os.version_id=p_version AND NOT EXISTS(
   SELECT 1 FROM cti.raw_documents rd JOIN cti.stix_ingestion_items i ON i.document_id=rd.id
   WHERE rd.id=os.document_id AND rd.source_id=r.source_id AND os.extraction_method='validated_stix_import'
   AND i.imported_version_id=p_version AND i.status IN ('imported','duplicate') AND i.validated_at IS NOT NULL
   AND i.candidate_payload=v.payload AND rd.raw_payload->'objects'->i.item_index=v.payload
   AND rd.content_hash=encode(sha256(convert_to(rd.raw_text,'UTF8')),'hex')
   AND CASE WHEN rd.raw_text IS JSON OBJECT THEN rd.raw_text::jsonb=rd.raw_payload ELSE false END))
$fn$;
ALTER FUNCTION cti.v2_platform_common_review(bigint) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_platform_common_review(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_platform_common_review(bigint) TO cti_v2_publish_rpc_owner;

-- Existing signatures, owners and grants remain unchanged.
CREATE OR REPLACE FUNCTION cti.v2_can_read_version(p_version BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor BIGINT; v_owner BIGINT; v_visibility TEXT; v_embargo TIMESTAMPTZ;
 v_org BIGINT; v_cross BOOLEAN; v_scope BOOLEAN; v_restricted BOOLEAN; v_platform BOOLEAN;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL THEN RETURN FALSE; END IF;
 SELECT p.owner_organization_id,p.visibility,p.embargo_until,o.v2_platform_owner
 INTO v_owner,v_visibility,v_embargo,v_platform
 FROM cti.object_access_policies p
 JOIN cti.organizations o ON o.id=p.owner_organization_id AND o.is_active IS TRUE
 WHERE p.version_id=p_version;
 IF NOT FOUND THEN RETURN FALSE; END IF;
 v_platform:=v_platform OR EXISTS(SELECT 1 FROM cti.v2_common_intel_approvals a WHERE a.version_id=p_version AND a.source_review_id IS NOT NULL);
 SELECT enabled INTO v_restricted FROM cti.v2_object_restrictions WHERE version_id=p_version;
 FOR v_org IN SELECT m.organization_id FROM cti.v2_org_memberships m
    JOIN cti.organizations o ON o.id=m.organization_id AND o.is_active IS TRUE
    WHERE m.user_id=v_actor AND m.enabled IS TRUE
      AND (m.expires_at IS NULL OR m.expires_at>current_timestamp)
 LOOP
  IF NOT cti.v2_has_permission(v_actor,v_org,'stix.object.read') THEN CONTINUE; END IF;
  v_cross:=(v_org<>v_owner);
  IF v_cross AND v_embargo IS NOT NULL AND v_embargo>current_timestamp THEN CONTINUE; END IF;
  IF v_restricted IS TRUE THEN
    v_scope:=cti.v2_member_allowed(p_version,v_actor,v_org);
  ELSE
    IF v_platform AND v_visibility='public' AND EXISTS(
      SELECT 1 FROM cti.v2_common_intel_approvals a WHERE a.version_id=p_version AND a.status='approved'
       AND a.source_reviewed AND a.markings_reviewed AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
       AND a.source_review_id=cti.v2_platform_common_review(p_version)) THEN RETURN TRUE; END IF;
    v_scope := (v_org=v_owner)
       OR (NOT v_platform AND v_visibility='public' AND EXISTS(
         SELECT 1 FROM cti.v2_common_intel_approvals a
         WHERE a.version_id=p_version AND a.status='approved'
           AND a.source_reviewed IS TRUE AND a.markings_reviewed IS TRUE
           AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL))
       OR (v_visibility='shared' AND EXISTS (
          SELECT 1 FROM cti.organization_object_grants g
          WHERE g.version_id=p_version AND g.organization_id=v_org AND g.can_read IS TRUE
            AND (g.expires_at IS NULL OR g.expires_at>current_timestamp)))
       OR EXISTS (
          SELECT 1 FROM cti.stix_ingestion_items i
          JOIN cti.raw_documents rd ON rd.id=i.document_id
          JOIN cti.data_sources ds ON ds.id=rd.source_id
          JOIN cti.object_sources os ON os.document_id=i.document_id
             AND os.version_id=i.imported_version_id AND os.extraction_method='validated_stix_import'
          WHERE i.imported_version_id=p_version AND i.status IN ('imported','duplicate')
            AND i.validated_at IS NOT NULL AND ds.owner_organization_id=v_org
       );
  END IF;
  IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN
    RETURN TRUE;
  END IF;
 END LOOP;
 RETURN FALSE;
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_publish_common(p_version bigint,p_source_evidence text,p_license_evidence text,p_marking_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_embargo timestamptz; v_external boolean; v_now timestamptz:=clock_timestamp(); v_platform boolean; v_review uuid;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

 OR EXISTS(SELECT 1 FROM cti.stix_version_conflicts WHERE existing_version_id=p_version AND status IN ('open','reviewing'))
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions v WHERE v.version_id=p_version AND (NOT (v.payload ? 'revoked') OR v.payload->'revoked'='false'::jsonb))
 THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 SELECT v2_platform_owner INTO v_platform FROM cti.organizations WHERE id=v_owner;
 IF NOT FOUND THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 v_platform:=v_platform OR EXISTS(SELECT 1 FROM cti.v2_common_intel_approvals a WHERE a.version_id=p_version AND a.source_review_id IS NOT NULL);
 IF v_platform THEN
   v_review:=cti.v2_platform_common_review(p_version);
   IF v_review IS NULL THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 ELSE
   IF cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE
   OR cti.v2_marking_allowed(p_version,v_actor,v_owner,true) IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.object_sources os JOIN cti.raw_documents rd ON rd.id=os.document_id JOIN cti.data_sources ds ON ds.id=rd.source_id WHERE os.version_id=p_version AND ds.owner_organization_id=v_owner)
 OR EXISTS(SELECT 1 FROM cti.object_sources os JOIN cti.raw_documents rd ON rd.id=os.document_id JOIN cti.data_sources ds ON ds.id=rd.source_id WHERE os.version_id=p_version AND (ds.owner_organization_id IS DISTINCT FROM v_owner OR ds.redistribution_allowed IS DISTINCT FROM TRUE OR nullif(btrim(ds.license_info),'') IS NULL)) THEN RAISE EXCEPTION 'Publication denied' USING ERRCODE='42501'; END IF;
 END IF;
 INSERT INTO cti.v2_common_intel_approvals(version_id,status,reviewer_id,license_evidence,source_reviewed,markings_reviewed,approved_at,revoked_at,source_review_id)
 VALUES(p_version,'approved',v_actor,p_license_evidence,true,true,v_now,NULL,v_review)
 ON CONFLICT(version_id) DO UPDATE SET status='approved',reviewer_id=excluded.reviewer_id,license_evidence=excluded.license_evidence,source_reviewed=true,markings_reviewed=true,approved_at=excluded.approved_at,revoked_at=NULL,source_review_id=excluded.source_review_id;
 UPDATE cti.object_access_policies SET visibility='public' WHERE version_id=p_version;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.publish','stix_version',p_version::text,'success',p_request,jsonb_build_object('source_evidence',p_source_evidence,'license_evidence',p_license_evidence,'marking_evidence',p_marking_evidence,'scope','internal_common_only','source_review_id',v_review));
END $fn$;

-- Source identity changes revoke the existing review instead of allowing a later
-- restoration of old metadata to revive approval. The current source writer must
-- be trusted to revoke; otherwise its transaction fails closed.
CREATE FUNCTION cti.v2_invalidate_common_source_review() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF (OLD.name,OLD.source_type,OLD.base_url,OLD.license_info,OLD.owner_organization_id)
    IS DISTINCT FROM (NEW.name,NEW.source_type,NEW.base_url,NEW.license_info,NEW.owner_organization_id) THEN
  UPDATE cti.v2_common_source_reviews SET revoked_at=clock_timestamp(),revoke_reason='Source identity or license changed'
    WHERE source_id=OLD.id AND revoked_at IS NULL;
 END IF;
 RETURN NEW;
END $fn$;
REVOKE ALL ON FUNCTION cti.v2_invalidate_common_source_review() FROM PUBLIC;
CREATE TRIGGER v2_common_source_changed AFTER UPDATE OF name,source_type,base_url,license_info,owner_organization_id ON cti.data_sources FOR EACH ROW EXECUTE FUNCTION cti.v2_invalidate_common_source_review();
CREATE FUNCTION cti.v2_invalidate_common_owner_review() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF OLD.v2_platform_owner AND NOT NEW.v2_platform_owner THEN
   RAISE EXCEPTION 'Platform owner designation requires a dedicated maintenance migration' USING ERRCODE='42501';
 END IF;
 IF OLD.v2_platform_owner AND OLD.is_active AND NOT NEW.is_active THEN
   UPDATE cti.v2_common_source_reviews SET revoked_at=clock_timestamp(),revoke_reason='Owner deactivated'
     WHERE owner_id=OLD.id AND revoked_at IS NULL;
 END IF;
 RETURN NEW;
END $fn$;
REVOKE ALL ON FUNCTION cti.v2_invalidate_common_owner_review() FROM PUBLIC;
CREATE TRIGGER v2_common_owner_changed AFTER UPDATE OF v2_platform_owner,is_active ON cti.organizations FOR EACH ROW EXECUTE FUNCTION cti.v2_invalidate_common_owner_review();
ALTER TABLE cti.v2_common_source_reviews ENABLE ALWAYS TRIGGER v2_common_review_history_guard;
ALTER TABLE cti.v2_common_source_reviews ENABLE ALWAYS TRIGGER v2_common_review_no_truncate;
ALTER TABLE cti.data_sources ENABLE ALWAYS TRIGGER v2_common_source_changed;
ALTER TABLE cti.organizations ENABLE ALWAYS TRIGGER v2_common_owner_changed;
