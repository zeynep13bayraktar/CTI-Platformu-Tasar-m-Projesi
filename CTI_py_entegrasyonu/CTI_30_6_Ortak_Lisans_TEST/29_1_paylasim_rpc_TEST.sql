-- Rollback-only test migration. Run only through cti_v2_paylasim_test.py.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' THEN
  RAISE EXCEPTION 'Test DB only';
 END IF;
 IF to_regprocedure('cti.v2_actor_id()') IS NULL OR to_regclass('cti.v2_object_restrictions') IS NULL THEN
  RAISE EXCEPTION 'Migration 28 missing';
 END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='cti_v2_share_rpc_owner') THEN
  RAISE EXCEPTION 'Role collision; stop';
 END IF;
END $guard$;
CREATE ROLE cti_v2_share_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_share_rpc_owner, cti_audit_function_owner;
-- Audit trigger already has a SELECT RLS policy; add missing column privileges.
GRANT SELECT (id,audit_actor_ref,organization_id) ON cti.users TO cti_audit_function_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint) TO cti_audit_function_owner;
-- Audit user identity is now derived from authenticated database binding.
-- Secondary organization requires verified active membership.
CREATE OR REPLACE FUNCTION cti.audit_capture_actor()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_ref uuid; v_primary bigint; v_actor bigint;
BEGIN
 IF NEW.actor_user_id IS NOT NULL THEN
  v_actor:=cti.v2_actor_id();
  IF v_actor IS DISTINCT FROM NEW.actor_user_id THEN
   RAISE EXCEPTION 'Audit actor denied' USING ERRCODE='42501';
  END IF;
  SELECT u.audit_actor_ref,u.organization_id INTO v_ref,v_primary FROM cti.users u WHERE u.id=v_actor;
  IF NOT FOUND THEN RAISE EXCEPTION 'Audit actor denied' USING ERRCODE='42501'; END IF;
  NEW.organization_id:=coalesce(NEW.organization_id,v_primary);
  IF cti.v2_has_membership(v_actor,NEW.organization_id) IS DISTINCT FROM TRUE THEN
   RAISE EXCEPTION 'Audit organization denied' USING ERRCODE='42501';
  END IF;
  NEW.actor_ref:=v_ref; NEW.actor_kind:='user';
 ELSE
  IF NEW.actor_kind='user' THEN RAISE EXCEPTION 'Audit actor required' USING ERRCODE='42501'; END IF;
  NEW.actor_ref:=NULL;
 END IF;
 RETURN NEW;
END $fn$;
-- Dedicated non-login function owner, no direct permissions for tenant readers.
GRANT SELECT ON cti.object_access_policies,cti.organization_object_grants,cti.organizations,cti.v2_object_restrictions,cti.stix_object_versions TO cti_v2_share_rpc_owner;
GRANT UPDATE (visibility) ON cti.object_access_policies TO cti_v2_share_rpc_owner;
GRANT INSERT (version_id,organization_id,can_read,can_redistribute,granted_by_user_id,granted_at,expires_at), UPDATE (can_read,can_redistribute,granted_by_user_id,granted_at,expires_at), DELETE ON cti.organization_object_grants TO cti_v2_share_rpc_owner;
GRANT INSERT (actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_share_rpc_owner;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_share_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_permission(bigint,bigint,text),cti.v2_marking_allowed(bigint,bigint,bigint,boolean),cti.stix_cross_org_marking_safe(bigint) TO cti_v2_share_rpc_owner;
DO $pol$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['object_access_policies','organization_object_grants','organizations','v2_object_restrictions','stix_object_versions'] LOOP
  EXECUTE format('CREATE POLICY v2_share_rpc_internal_read ON cti.%I FOR SELECT TO cti_v2_share_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_share_rpc_visibility_update ON cti.object_access_policies FOR UPDATE TO cti_v2_share_rpc_owner USING (true) WITH CHECK (visibility='shared');
CREATE POLICY v2_share_rpc_grant_insert ON cti.organization_object_grants FOR INSERT TO cti_v2_share_rpc_owner WITH CHECK (can_read AND NOT can_redistribute);
CREATE POLICY v2_share_rpc_grant_update ON cti.organization_object_grants FOR UPDATE TO cti_v2_share_rpc_owner USING (NOT can_redistribute) WITH CHECK (can_read AND NOT can_redistribute);
CREATE POLICY v2_share_rpc_grant_delete ON cti.organization_object_grants FOR DELETE TO cti_v2_share_rpc_owner USING (true);
CREATE POLICY v2_share_rpc_audit_insert ON cti.audit_logs FOR INSERT TO cti_v2_share_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('stix.object.share','stix.object.share.revoke'));

-- Owner organization and actor are determined by DB, not request-supplied IDs.
-- This first slice permits only read grants, unmarked/CLEAR, with review evidence.
CREATE FUNCTION cti.v2_grant_org_read(p_version bigint,p_recipient bigint,p_expires timestamptz,p_review_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_embargo timestamptz; v_now timestamptz:=clock_timestamp();
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_recipient IS NULL OR p_request IS NULL OR nullif(btrim(p_review_evidence),'') IS NULL OR length(p_review_evidence)>4000 OR (p_expires IS NOT NULL AND p_expires<=v_now) THEN
  RAISE EXCEPTION 'Share denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.taxii:'||p_version::text,0));
 SELECT owner_organization_id,visibility,embargo_until INTO v_owner,v_visibility,v_embargo
 FROM cti.object_access_policies WHERE version_id=p_version FOR UPDATE;
 IF NOT FOUND OR v_owner=p_recipient OR v_visibility NOT IN ('private','organization','shared') OR (v_embargo IS NOT NULL AND v_embargo>v_now)
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.share') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.read') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.organizations o WHERE o.id=p_recipient AND o.is_active IS TRUE)
 OR EXISTS(SELECT 1 FROM cti.v2_object_restrictions r WHERE r.version_id=p_version AND r.enabled IS TRUE)
 OR cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE
 OR cti.v2_marking_allowed(p_version,v_actor,v_owner,true) IS DISTINCT FROM TRUE
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants g WHERE g.version_id=p_version AND g.organization_id=p_recipient AND g.can_redistribute IS TRUE) THEN
  RAISE EXCEPTION 'Share denied' USING ERRCODE='42501'; END IF;
 UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=p_version;
 INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read,can_redistribute,granted_by_user_id,granted_at,expires_at)
 VALUES(p_version,p_recipient,true,false,v_actor,v_now,p_expires)
 ON CONFLICT(version_id,organization_id) DO UPDATE SET can_read=true,can_redistribute=false,granted_by_user_id=excluded.granted_by_user_id,granted_at=excluded.granted_at,expires_at=excluded.expires_at;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.share','stix_version',p_version::text,'success',p_request,jsonb_build_object('recipient_organization_id',p_recipient,'expires_at',p_expires,'review_evidence',p_review_evidence,'can_redistribute',false));
END $fn$;
ALTER FUNCTION cti.v2_grant_org_read(bigint,bigint,timestamptz,text,uuid) OWNER TO cti_v2_share_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_grant_org_read(bigint,bigint,timestamptz,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_grant_org_read(bigint,bigint,timestamptz,text,uuid) TO cti_tenant_reader;

CREATE FUNCTION cti.v2_revoke_org_grant(p_version bigint,p_recipient bigint,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_recipient IS NULL OR p_request IS NULL THEN RAISE EXCEPTION 'Share denied' USING ERRCODE='42501'; END IF;
 -- Serialize all grants/revocations for this version using the same policy row lock.
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.taxii:'||p_version::text,0));
 SELECT owner_organization_id INTO v_owner FROM cti.object_access_policies WHERE version_id=p_version FOR UPDATE;
 IF NOT FOUND OR cti.v2_has_permission(v_actor,v_owner,'stix.object.share') IS DISTINCT FROM TRUE THEN
  RAISE EXCEPTION 'Share denied' USING ERRCODE='42501'; END IF;
 DELETE FROM cti.organization_object_grants WHERE version_id=p_version AND organization_id=p_recipient;
 IF NOT FOUND THEN RAISE EXCEPTION 'Share denied' USING ERRCODE='42501'; END IF;
 -- Do not change public/AM/provenance or other grant paths on revoke.
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.share.revoke','stix_version',p_version::text,'success',p_request,jsonb_build_object('recipient_organization_id',p_recipient));
END $fn$;
ALTER FUNCTION cti.v2_revoke_org_grant(bigint,bigint,uuid) OWNER TO cti_v2_share_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_revoke_org_grant(bigint,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_revoke_org_grant(bigint,bigint,uuid) TO cti_tenant_reader;

-- 29.7B1: statement-scoped expiry; preserve owners, ACLs and signatures.
DO $timefix$
DECLARE f record; d text; n integer;
BEGIN
 FOR f IN SELECT * FROM (VALUES
  ('cti.can_tenant_read_collection(uuid)', 1),
  ('cti.has_version_read_entitlement(bigint, bigint)', 2),
  ('cti.v2_can_read_version(bigint)', 3),
  ('cti.v2_has_membership(bigint, bigint)', 1),
  ('cti.v2_marking_allowed(bigint, bigint, bigint, boolean)', 1),
  ('cti.v2_member_allowed(bigint, bigint, bigint)', 1)
 ) AS x(signature, expected_count) LOOP
  d := pg_get_functiondef(to_regprocedure(f.signature));
  IF d IS NULL THEN RAISE EXCEPTION 'Missing expected time function: %', f.signature; END IF;
  SELECT count(*) INTO n FROM regexp_matches(d, '\mcurrent_timestamp\M', 'gi');
  IF n <> f.expected_count THEN RAISE EXCEPTION 'Unexpected time function definition: %', f.signature; END IF;
  EXECUTE regexp_replace(d, '\mcurrent_timestamp\M', 'pg_catalog.statement_timestamp()', 'gi');
 END LOOP;
END $timefix$;
