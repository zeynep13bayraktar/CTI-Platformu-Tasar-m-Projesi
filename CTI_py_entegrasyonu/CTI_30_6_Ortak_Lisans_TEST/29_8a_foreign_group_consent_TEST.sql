-- 29.8A: explicit bilateral foreign-group consent. Isolated cluster only.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regprocedure('cti.v2_get_group_review(bigint)') IS NULL THEN RAISE EXCEPTION 'Isolated D candidate required'; END IF;
END $guard$;
CREATE TABLE cti.v2_foreign_group_consents (
 id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
 version_id bigint NOT NULL REFERENCES cti.stix_object_versions(version_id) ON DELETE CASCADE,
 source_org bigint NOT NULL REFERENCES cti.organizations(id),
 target_org bigint NOT NULL REFERENCES cti.organizations(id),
 group_id bigint NOT NULL REFERENCES cti.v2_groups(id) ON DELETE CASCADE,
 requested_by bigint NOT NULL REFERENCES cti.users(id),
 requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 expires_at timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','revoked')),
 group_revision uuid,
 approved_by bigint REFERENCES cti.users(id), approved_at timestamptz,
 revoked_by bigint REFERENCES cti.users(id), revoked_at timestamptz,
 CHECK(source_org<>target_org), CHECK(expires_at>requested_at),
 CHECK(status<>'approved' OR (group_revision IS NOT NULL AND approved_by IS NOT NULL AND approved_at IS NOT NULL AND approved_by<>requested_by)),
 CHECK(status<>'revoked' OR (revoked_by IS NOT NULL AND revoked_at IS NOT NULL))
);
ALTER TABLE cti.v2_foreign_group_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_foreign_group_consents FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_foreign_group_consents FROM PUBLIC,cti_tenant_reader;
GRANT SELECT,INSERT,UPDATE ON cti.v2_foreign_group_consents TO cti_v2_am_rpc_owner;
GRANT SELECT ON cti.v2_foreign_group_consents TO cti_security_function_owner;
CREATE POLICY v2_fgc_manage ON cti.v2_foreign_group_consents TO cti_v2_am_rpc_owner USING (true) WITH CHECK (true);
CREATE POLICY v2_fgc_read ON cti.v2_foreign_group_consents FOR SELECT TO cti_security_function_owner USING (true);
ALTER TABLE cti.v2_authorized_members ADD COLUMN foreign_consent_id uuid REFERENCES cti.v2_foreign_group_consents(id) ON DELETE CASCADE;
ALTER TABLE cti.v2_authorized_members ADD CHECK (foreign_consent_id IS NULL OR member_kind='group');
CREATE INDEX v2_fgc_group ON cti.v2_foreign_group_consents(group_id);
CREATE POLICY v2_fgc_audit ON cti.audit_logs FOR INSERT TO cti_v2_am_rpc_owner WITH CHECK (actor_kind='user' AND event_status='success' AND action IN ('am.foreign.request','am.foreign.approve','am.foreign.revoke'));
CREATE FUNCTION cti.v2_request_foreign_group(p_version bigint,p_group bigint,p_expires timestamptz,p_reason text,p_request uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); src bigint; dst bigint; consent uuid; t timestamptz:=clock_timestamp();
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR a IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR p_expires IS NULL OR NOT isfinite(p_expires) OR p_expires<=t OR p_expires>t+interval '30 days' THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 SELECT owner_organization_id INTO src FROM cti.object_access_policies WHERE version_id=p_version AND visibility IN ('private','organization') AND NOT redistribution_allowed FOR UPDATE;
 SELECT organization_id INTO dst FROM cti.v2_groups WHERE id=p_group AND enabled;
 IF src IS NULL OR dst IS NULL OR src=dst OR cti.v2_has_permission(a,src,'stix.object.members.manage') IS DISTINCT FROM TRUE OR cti.v2_has_permission(a,src,'stix.object.read') IS DISTINCT FROM TRUE OR cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=p_version AND object_type IN ('report','note','opinion','grouping','incident')) THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_foreign_group_consents(version_id,source_org,target_org,group_id,requested_by,expires_at) VALUES(p_version,src,dst,p_group,a,p_expires) RETURNING id INTO consent;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,src,'am.foreign.request','group_consent',consent::text,'success',p_request,jsonb_build_object('reason',p_reason,'version_id',p_version,'group_id',p_group));
 RETURN consent;
END $fn$;
CREATE FUNCTION cti.v2_decide_foreign_group(p_id uuid,p_action text,p_revision uuid,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); r cti.v2_foreign_group_consents%ROWTYPE; acting_org bigint; t timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR a IS NULL OR p_request IS NULL OR p_action IS NULL OR p_action NOT IN ('approve','revoke') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO r FROM cti.v2_foreign_group_consents WHERE id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 IF cti.v2_has_permission(a,r.target_org,'stix.object.members.manage') IS TRUE THEN acting_org:=r.target_org;
 ELSIF p_action='revoke' AND cti.v2_has_permission(a,r.source_org,'stix.object.members.manage') IS TRUE THEN acting_org:=r.source_org;
 ELSE RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||r.target_org::text,0));
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.iam.group:'||r.group_id::text,0));
 SELECT * INTO r FROM cti.v2_foreign_group_consents WHERE id=p_id FOR UPDATE;
 t:=clock_timestamp();
 IF NOT FOUND OR cti.v2_has_permission(a,acting_org,'stix.object.members.manage') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 IF p_action='approve' THEN
  IF r.status<>'pending' OR r.expires_at<=t OR a=r.requested_by OR p_revision IS NULL OR NOT EXISTS(SELECT 1 FROM cti.v2_groups g WHERE g.id=r.group_id AND g.organization_id=r.target_org AND g.enabled AND g.v2_review_revision=p_revision) THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
  UPDATE cti.v2_foreign_group_consents SET status='approved',group_revision=p_revision,approved_by=a,approved_at=t WHERE id=p_id;
 ELSE
  IF r.status='revoked' OR p_revision IS NOT NULL THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
  UPDATE cti.v2_foreign_group_consents SET status='revoked',revoked_by=a,revoked_at=t WHERE id=p_id;
 END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,acting_org,'am.foreign.'||p_action,'group_consent',p_id::text,'success',p_request,jsonb_build_object('reason',p_reason,'group_id',r.group_id,'group_revision',p_revision));
END $fn$;
CREATE FUNCTION cti.v2_foreign_group_status(p_id uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE r cti.v2_foreign_group_consents%ROWTYPE; a bigint:=cti.v2_actor_id();
BEGIN
 SELECT * INTO r FROM cti.v2_foreign_group_consents WHERE id=p_id;
 IF NOT FOUND OR (cti.v2_has_permission(a,r.source_org,'stix.object.members.manage') IS DISTINCT FROM TRUE AND cti.v2_has_permission(a,r.target_org,'stix.object.members.manage') IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('id',r.id,'source_org',r.source_org,'target_org',r.target_org,'group_id',r.group_id,'status',r.status,'group_revision',r.group_revision,'expires_at',r.expires_at);
END $fn$;
ALTER FUNCTION cti.v2_request_foreign_group(bigint,bigint,timestamptz,text,uuid) OWNER TO cti_v2_am_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_request_foreign_group(bigint,bigint,timestamptz,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_request_foreign_group(bigint,bigint,timestamptz,text,uuid) TO cti_tenant_reader;
ALTER FUNCTION cti.v2_decide_foreign_group(uuid,text,uuid,text,uuid) OWNER TO cti_v2_am_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_decide_foreign_group(uuid,text,uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_decide_foreign_group(uuid,text,uuid,text,uuid) TO cti_tenant_reader;
ALTER FUNCTION cti.v2_foreign_group_status(uuid) OWNER TO cti_v2_am_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_foreign_group_status(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_foreign_group_status(uuid) TO cti_tenant_reader;
CREATE OR REPLACE FUNCTION cti.v2_member_allowed(p_version bigint,p_actor bigint,p_org bigint)
 RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(SELECT 1 FROM cti.v2_authorized_members a WHERE a.version_id=p_version
 AND (a.expires_at IS NULL OR a.expires_at>statement_timestamp()) AND (
 (a.member_kind='user' AND a.member_id=p_actor) OR (a.member_kind='organization' AND a.member_id=p_org)
 OR (a.member_kind='group' AND EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled
 WHERE gu.group_id=a.member_id AND gu.user_id=p_actor AND gu.organization_id=p_org AND g.v2_review_revision=a.group_review_revision
 AND EXISTS (SELECT 1 FROM cti.object_access_policies op WHERE op.version_id=p_version AND (
 (op.owner_organization_id=g.organization_id AND a.foreign_consent_id IS NULL) OR EXISTS (
 SELECT 1 FROM cti.v2_foreign_group_consents f WHERE f.id=a.foreign_consent_id AND f.version_id=p_version AND f.source_org=op.owner_organization_id AND f.target_org=g.organization_id AND f.group_id=g.id AND f.status='approved' AND f.group_revision=g.v2_review_revision AND f.expires_at>statement_timestamp())))))))
$fn$;
CREATE OR REPLACE FUNCTION cti.v2_replace_authorized_members(p_version bigint,p_members jsonb,p_review text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_external boolean; v_embargo timestamptz;
 v_now timestamptz:=clock_timestamp(); v_item jsonb; v_kind text; v_id bigint; v_expires timestamptz; v_old jsonb; v_new jsonb; v_lock_id bigint;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL OR p_version IS NULL OR p_request IS NULL OR nullif(btrim(p_review),'') IS NULL OR length(p_review)>4000
 OR jsonb_typeof(p_members) IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 IF jsonb_array_length(p_members)>500 THEN RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 -- Management commands require a fresh statement snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'Members denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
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
  IF (v_item - ARRAY['member_kind','member_id','expires_at','group_revision','foreign_consent_id']::text[]) <> '{}'::jsonb
  OR jsonb_typeof(v_item->'member_kind') IS DISTINCT FROM 'string'
  OR jsonb_typeof(v_item->'member_id') IS DISTINCT FROM 'number'
  OR (v_item->>'member_id') !~ '^[1-9][0-9]{0,18}$'
  OR (v_item ? 'expires_at' AND jsonb_typeof(v_item->'expires_at') NOT IN ('null','string')) THEN
   RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
  v_kind:=v_item->>'member_kind';
  IF (v_kind='group' AND (jsonb_typeof(v_item->'group_revision') IS DISTINCT FROM 'string'
       OR (v_item->>'group_revision') !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'))
     OR (v_kind<>'group' AND v_item ? 'group_revision') THEN
   RAISE EXCEPTION 'Members denied: group revision required' USING ERRCODE='42501'; END IF;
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
 -- Lock only the organizations and groups actually reviewed. Organization locks
 -- are shared with group edits and exclusive with membership changes (cascades).
 -- Stable ordering for multi-group requests; fail closed on contention.
 FOR v_lock_id IN SELECT DISTINCT g.organization_id FROM jsonb_array_elements(p_members) e(v)
  JOIN cti.v2_groups g ON g.id=(v->>'member_id')::bigint WHERE v->>'member_kind'='group' ORDER BY 1 LOOP
  IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||v_lock_id::text,0)) THEN
   RAISE EXCEPTION 'Members denied: organization membership change; review again' USING ERRCODE='42501'; END IF;
 END LOOP;
 FOR v_lock_id IN SELECT (v->>'member_id')::bigint FROM jsonb_array_elements(p_members) e(v)
  WHERE v->>'member_kind'='group' ORDER BY 1 LOOP
  IF NOT pg_try_advisory_xact_lock(hashtextextended('cti.iam.group:'||v_lock_id::text,0)) THEN
   RAISE EXCEPTION 'Members denied: group change; review again' USING ERRCODE='42501'; END IF;
 END LOOP;
 IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_members) e(v) WHERE v->>'member_kind'='group'
  AND NOT EXISTS (SELECT 1 FROM cti.v2_groups g JOIN cti.organizations o ON o.id=g.organization_id AND o.is_active
   WHERE g.id=(v->>'member_id')::bigint AND g.enabled AND g.v2_review_revision=(v->>'group_revision')::uuid)) THEN
  RAISE EXCEPTION 'Members denied: stale group review' USING ERRCODE='42501'; END IF;
 -- Foreign group consent is mandatory and bound to this version, group and reviewed revision.
 IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_members) e(v) WHERE
  (v ? 'foreign_consent_id' AND (v->>'member_kind'<>'group' OR jsonb_typeof(v->'foreign_consent_id') IS DISTINCT FROM 'string' OR (v->>'foreign_consent_id') !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'))) THEN RAISE EXCEPTION 'Members denied: invalid consent' USING ERRCODE='42501'; END IF;
 IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_members) e(v) JOIN cti.v2_groups g ON v->>'member_kind'='group' AND g.id=(v->>'member_id')::bigint WHERE
  (g.organization_id=v_owner AND v ? 'foreign_consent_id') OR (g.organization_id<>v_owner AND NOT EXISTS (SELECT 1 FROM cti.v2_foreign_group_consents f WHERE f.id=(v->>'foreign_consent_id')::uuid AND f.version_id=p_version AND f.source_org=v_owner AND f.target_org=g.organization_id AND f.group_id=g.id AND f.status='approved' AND f.group_revision=g.v2_review_revision AND f.expires_at>clock_timestamp()))) THEN RAISE EXCEPTION 'Members denied: foreign group consent required' USING ERRCODE='42501'; END IF;
 -- Recheck authority after lock acquisition and reject expired entries.
 v_now:=clock_timestamp();
 IF cti.v2_has_permission(v_actor,v_owner,'stix.object.members.manage') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(v_actor,v_owner,'stix.object.read') IS DISTINCT FROM TRUE
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_members) e(v) WHERE (v->>'expires_at')::timestamptz<=v_now) THEN
  RAISE EXCEPTION 'Members denied' USING ERRCODE='42501'; END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('member_kind',member_kind,'member_id',member_id,'expires_at',expires_at,'group_revision',group_review_revision,'foreign_consent_id',foreign_consent_id) ORDER BY member_kind,member_id),'[]'::jsonb) INTO v_old FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.v2_object_restrictions(version_id,enabled,changed_by,changed_at) VALUES(p_version,true,v_actor,v_now)
 ON CONFLICT(version_id) DO UPDATE SET enabled=true,changed_by=excluded.changed_by,changed_at=excluded.changed_at;
 DELETE FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.v2_authorized_members(version_id,member_kind,member_id,expires_at,granted_by,granted_at,group_review_revision,foreign_consent_id)
 SELECT p_version,v->>'member_kind',(v->>'member_id')::bigint,(v->>'expires_at')::timestamptz,v_actor,v_now,(v->>'group_revision')::uuid,(v->>'foreign_consent_id')::uuid FROM jsonb_array_elements(p_members) e(v);
 SELECT coalesce(jsonb_agg(jsonb_build_object('member_kind',member_kind,'member_id',member_id,'expires_at',expires_at,'group_revision',group_review_revision,'foreign_consent_id',foreign_consent_id) ORDER BY member_kind,member_id),'[]'::jsonb) INTO v_new FROM cti.v2_authorized_members WHERE version_id=p_version;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,v_owner,'stix.object.members.replace','stix_version',p_version::text,'success',p_request,jsonb_build_object('previous_members',v_old,'new_members',v_new,'review_evidence',p_review,'restriction_enabled',true));
END $fn$;

