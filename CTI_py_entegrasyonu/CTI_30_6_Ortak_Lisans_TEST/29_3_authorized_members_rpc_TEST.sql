-- Rollback-only candidate; apply after 29.1 + 29.2 in the same transaction.
DO $guard$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037'
 OR to_regprocedure('cti.v2_publish_common(bigint,text,text,text,uuid)') IS NULL THEN
  RAISE EXCEPTION 'Test DB / 29.1 + 29.2 required';
 END IF;
END $guard$;
CREATE ROLE cti_v2_am_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_am_rpc_owner;
GRANT SELECT ON cti.object_access_policies,cti.organization_object_grants,cti.v2_object_restrictions,cti.v2_authorized_members,cti.v2_common_intel_approvals,cti.stix_object_versions,cti.organizations,cti.v2_groups,cti.v2_org_memberships TO cti_v2_am_rpc_owner;
GRANT SELECT (id,is_active,organization_id) ON cti.users TO cti_v2_am_rpc_owner;
-- Column UPDATE privilege is needed for SELECT FOR UPDATE. WITH CHECK false blocks actual policy writes.
GRANT UPDATE (visibility) ON cti.object_access_policies TO cti_v2_am_rpc_owner;
GRANT INSERT,UPDATE ON cti.v2_object_restrictions TO cti_v2_am_rpc_owner;
GRANT INSERT,DELETE ON cti.v2_authorized_members TO cti_v2_am_rpc_owner;
GRANT USAGE ON SEQUENCE cti.v2_authorized_members_id_seq,cti.audit_logs_id_seq TO cti_v2_am_rpc_owner;
GRANT INSERT (actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_am_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_permission(bigint,bigint,text),cti.v2_has_membership(bigint,bigint),cti.v2_marking_allowed(bigint,bigint,bigint,boolean),cti.stix_cross_org_marking_safe(bigint) TO cti_v2_am_rpc_owner;
DO $pol$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['object_access_policies','organization_object_grants','v2_object_restrictions','v2_authorized_members','v2_common_intel_approvals','stix_object_versions','organizations','users','v2_groups','v2_org_memberships'] LOOP
  EXECUTE format('CREATE POLICY v2_am_rpc_internal_read ON cti.%I FOR SELECT TO cti_v2_am_rpc_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_am_rpc_lock ON cti.object_access_policies FOR UPDATE TO cti_v2_am_rpc_owner USING (true) WITH CHECK (false);
CREATE POLICY v2_am_rpc_restrict_insert ON cti.v2_object_restrictions FOR INSERT TO cti_v2_am_rpc_owner WITH CHECK (enabled);
CREATE POLICY v2_am_rpc_restrict_update ON cti.v2_object_restrictions FOR UPDATE TO cti_v2_am_rpc_owner USING (true) WITH CHECK (enabled);
CREATE POLICY v2_am_rpc_members_insert ON cti.v2_authorized_members FOR INSERT TO cti_v2_am_rpc_owner WITH CHECK (true);
CREATE POLICY v2_am_rpc_members_delete ON cti.v2_authorized_members FOR DELETE TO cti_v2_am_rpc_owner USING (true);
CREATE POLICY v2_am_rpc_audit_insert ON cti.audit_logs FOR INSERT TO cti_v2_am_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action='stix.object.members.replace');

-- Atomic replacement: no intermediate open state. Empty list explicitly means lockdown.
-- This slice only handles private, unmarked/CLEAR containers; no disable/fallback RPC.
CREATE FUNCTION cti.v2_replace_authorized_members(p_version bigint,p_members jsonb,p_review text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_external boolean; v_embargo timestamptz;
 v_now timestamptz:=clock_timestamp(); v_item jsonb; v_kind text; v_id bigint; v_expires timestamptz; v_old jsonb; v_new jsonb;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_request IS NULL OR nullif(btrim(p_review),'') IS NULL OR length(p_review)>4000
 OR jsonb_typeof(p_members) IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 IF jsonb_array_length(p_members)>500 THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 -- 29.7B2C: shared IAM serialization, before acquiring the object row lock.
 -- A stale snapshot is not a supported management transaction.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'Members denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 -- Reject concurrent IAM edits rather than approving a potentially stale group review.
 IF NOT pg_try_advisory_xact_lock(2905002::bigint) THEN
  RAISE EXCEPTION 'Members denied: concurrent IAM change; review again' USING ERRCODE='42501'; END IF;
 -- Refresh the time after the authorization gate.
 v_now:=clock_timestamp();
 SELECT owner_organization_id,visibility,redistribution_allowed,embargo_until INTO v_owner,v_visibility,v_external,v_embargo
 FROM cti.object_access_policies WHERE version_id=p_version FOR UPDATE;
 IF NOT FOUND OR v_visibility NOT IN ('private','organization') OR v_external IS DISTINCT FROM FALSE
 OR (v_embargo IS NOT NULL AND v_embargo>v_now)
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.members.manage') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.read') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=p_version AND object_type IN ('report','note','opinion','grouping','incident') AND (NOT(payload ? 'revoked') OR payload->'revoked'='false'::jsonb))
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id=p_version)
 OR EXISTS(SELECT 1 FROM cti.v2_common_intel_approvals WHERE version_id=p_version AND status='approved')
 OR cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE
 OR cti.v2_marking_allowed(p_version,v_actor,v_owner,true) IS DISTINCT FROM TRUE THEN
  RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 -- Validate every entry before touching the existing list.
 FOR v_item IN SELECT value FROM jsonb_array_elements(p_members) LOOP
  IF jsonb_typeof(v_item) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
  IF (v_item - ARRAY['member_kind','member_id','expires_at']::text[]) <> '{}'::jsonb
  OR jsonb_typeof(v_item->'member_kind') IS DISTINCT FROM 'string'
  OR jsonb_typeof(v_item->'member_id') IS DISTINCT FROM 'number'
  OR (v_item->>'member_id') !~ '^[1-9][0-9]{0,18}$'
  OR (v_item ? 'expires_at' AND jsonb_typeof(v_item->'expires_at') NOT IN ('null','string')) THEN
   RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
  v_kind:=v_item->>'member_kind';
  BEGIN
   v_id:=(v_item->>'member_id')::bigint;
   IF v_item->>'expires_at' IS NOT NULL AND (v_item->>'expires_at') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$' THEN
    RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
   v_expires:=(v_item->>'expires_at')::timestamptz;
  EXCEPTION WHEN data_exception THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END;
  IF (v_expires IS NOT NULL AND (NOT isfinite(v_expires) OR v_expires<=v_now))
  OR v_kind NOT IN ('user','group','organization')
  OR (v_kind='user' AND NOT EXISTS(SELECT 1 FROM cti.users u JOIN cti.organizations o ON o.id=u.organization_id AND o.is_active JOIN cti.v2_org_memberships m ON m.user_id=u.id WHERE u.id=v_id AND u.is_active AND cti.v2_has_membership(u.id,m.organization_id)))
  OR (v_kind='group' AND NOT EXISTS(SELECT 1 FROM cti.v2_groups g JOIN cti.organizations o ON o.id=g.organization_id AND o.is_active WHERE g.id=v_id AND g.enabled))
  OR (v_kind='organization' AND NOT EXISTS(SELECT 1 FROM cti.organizations WHERE id=v_id AND is_active)) THEN
   RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_members) e(v) GROUP BY v->>'member_kind',(v->>'member_id')::bigint HAVING count(*)>1) THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('member_kind',member_kind,'member_id',member_id,'expires_at',expires_at) ORDER BY member_kind,member_id),'[]'::jsonb) INTO v_old FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.v2_object_restrictions(version_id,enabled,changed_by,changed_at) VALUES(p_version,true,v_actor,v_now)
 ON CONFLICT(version_id) DO UPDATE SET enabled=true,changed_by=excluded.changed_by,changed_at=excluded.changed_at;
 DELETE FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.v2_authorized_members(version_id,member_kind,member_id,expires_at,granted_by,granted_at)
 SELECT p_version,v->>'member_kind',(v->>'member_id')::bigint,(v->>'expires_at')::timestamptz,v_actor,v_now FROM jsonb_array_elements(p_members) e(v);
 SELECT coalesce(jsonb_agg(jsonb_build_object('member_kind',member_kind,'member_id',member_id,'expires_at',expires_at) ORDER BY member_kind,member_id),'[]'::jsonb) INTO v_new FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.members.replace','stix_version',p_version::text,'success',p_request,jsonb_build_object('previous_members',v_old,'new_members',v_new,'review_evidence',p_review,'restriction_enabled',true));
END $fn$;
ALTER FUNCTION cti.v2_replace_authorized_members(bigint,jsonb,text,uuid) OWNER TO cti_v2_am_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_replace_authorized_members(bigint,jsonb,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_replace_authorized_members(bigint,jsonb,text,uuid) TO cti_tenant_reader;
