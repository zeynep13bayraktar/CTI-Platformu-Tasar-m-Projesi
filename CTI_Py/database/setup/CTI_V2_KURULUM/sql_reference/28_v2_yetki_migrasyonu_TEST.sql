-- CTI v2 / OpenCTI-inspired authorization. TEST CLONE ONLY.
-- Depends on the exact 2026-12-02 snapshot.
-- This is an implementation candidate. It is NOT accepted until all negative tests pass.
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='120s';
DO $pre$
BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' THEN
   RAISE EXCEPTION 'YANLIS VERITABANI: %. Sadece doğrulanmış TEST klonunda çalışır.',current_database();
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) THEN
   RAISE EXCEPTION 'Bu migrasyon gerçek postgres superuser ile kurulmalıdır';
 END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname='cti' AND c.relkind IN ('r','p')) <> 33 THEN
   RAISE EXCEPTION 'Ön koşul başarısız: 33 tablo bekleniyor';
 END IF;
 IF to_regprocedure('cti.can_tenant_read_version(bigint)') IS NULL OR
    to_regprocedure('cti.list_tenant_stix_versions(boolean,integer)') IS NULL THEN
   RAISE EXCEPTION 'Beklenen v1 fonksiyonları eksik';
 END IF;
END $pre$;

-- 1. Trusted identity, membership, RBAC, group and marking scope.
CREATE TABLE cti.v2_db_actor_bindings (
 db_role NAME PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES cti.users(id) ON DELETE RESTRICT,
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX v2_db_actor_bindings_user_idx ON cti.v2_db_actor_bindings(user_id);
CREATE TABLE cti.v2_org_memberships (
 user_id BIGINT NOT NULL REFERENCES cti.users(id) ON DELETE CASCADE,
 organization_id BIGINT NOT NULL REFERENCES cti.organizations(id) ON DELETE RESTRICT,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 expires_at TIMESTAMPTZ,
 PRIMARY KEY(user_id,organization_id)
);
CREATE TABLE cti.v2_org_user_roles (
 user_id BIGINT NOT NULL,
 organization_id BIGINT NOT NULL,
 role_id BIGINT NOT NULL REFERENCES cti.roles(id) ON DELETE RESTRICT,
 PRIMARY KEY(user_id,organization_id,role_id),
 FOREIGN KEY(user_id,organization_id) REFERENCES cti.v2_org_memberships(user_id,organization_id) ON DELETE CASCADE
);
CREATE TABLE cti.v2_groups (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 organization_id BIGINT NOT NULL REFERENCES cti.organizations(id),
 name TEXT NOT NULL CHECK(btrim(name)<>''),
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 UNIQUE(organization_id,name),
 UNIQUE(id,organization_id)
);
CREATE TABLE cti.v2_group_users (
 group_id BIGINT NOT NULL,
 organization_id BIGINT NOT NULL,
 user_id BIGINT NOT NULL,
 PRIMARY KEY(group_id,user_id),
 FOREIGN KEY(group_id,organization_id) REFERENCES cti.v2_groups(id,organization_id) ON DELETE CASCADE,
 FOREIGN KEY(user_id,organization_id) REFERENCES cti.v2_org_memberships(user_id,organization_id) ON DELETE CASCADE
);
CREATE TABLE cti.v2_group_roles (
 group_id BIGINT NOT NULL REFERENCES cti.v2_groups(id) ON DELETE CASCADE,
 role_id BIGINT NOT NULL REFERENCES cti.roles(id) ON DELETE RESTRICT,
 PRIMARY KEY(group_id,role_id)
);
CREATE TABLE cti.v2_marking_clearances (
 user_id BIGINT NOT NULL,
 organization_id BIGINT NOT NULL,
 marking_ref TEXT NOT NULL CHECK(btrim(marking_ref)<>''),
 expires_at TIMESTAMPTZ,
 PRIMARY KEY(user_id,organization_id,marking_ref),
 FOREIGN KEY(user_id,organization_id) REFERENCES cti.v2_org_memberships(user_id,organization_id) ON DELETE CASCADE
);

-- 2. Authorized members act as restrictive overriding scopes.
CREATE TABLE cti.v2_object_restrictions (
 version_id BIGINT PRIMARY KEY REFERENCES cti.stix_object_versions(version_id) ON DELETE CASCADE,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 changed_by BIGINT NOT NULL REFERENCES cti.users(id),
 changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE cti.v2_authorized_members (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 version_id BIGINT NOT NULL REFERENCES cti.v2_object_restrictions(version_id) ON DELETE CASCADE,
 member_kind TEXT NOT NULL CHECK(member_kind IN ('user','group','organization')),
 member_id BIGINT NOT NULL CHECK(member_id > 0),
 expires_at TIMESTAMPTZ,
 granted_by BIGINT NOT NULL REFERENCES cti.users(id),
 granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE(version_id,member_kind,member_id),
 CHECK(expires_at IS NULL OR expires_at > granted_at)
);
CREATE INDEX v2_members_version_kind_idx ON cti.v2_authorized_members(version_id,member_kind,member_id);

-- 3. Independently reviewed shared-intel policy. Existing "public" alone never suffices.
CREATE TABLE cti.v2_common_intel_approvals (
 version_id BIGINT PRIMARY KEY REFERENCES cti.stix_object_versions(version_id) ON DELETE CASCADE,
 status TEXT NOT NULL CHECK(status IN ('approved','revoked')),
 reviewer_id BIGINT NOT NULL REFERENCES cti.users(id),
 license_evidence TEXT NOT NULL CHECK(btrim(license_evidence)<>''),
 source_reviewed BOOLEAN NOT NULL DEFAULT FALSE,
 markings_reviewed BOOLEAN NOT NULL DEFAULT FALSE,
 approved_at TIMESTAMPTZ,
 revoked_at TIMESTAMPTZ,
 CHECK (status <> 'approved' OR
     (source_reviewed AND markings_reviewed AND approved_at IS NOT NULL AND revoked_at IS NULL)),
 CHECK (status <> 'revoked' OR revoked_at IS NOT NULL)
);

-- Trusted internal security functions ONLY. No direct SELECT/UPDATE for app roles.
DO $rls$
DECLARE t TEXT;
BEGIN
 FOREACH t IN ARRAY ARRAY[
   'v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles','v2_groups',
   'v2_group_users','v2_group_roles','v2_marking_clearances',
   'v2_object_restrictions','v2_authorized_members','v2_common_intel_approvals'
 ] LOOP
  EXECUTE format('ALTER TABLE cti.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE cti.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY v2_internal_security_read ON cti.%I FOR SELECT TO cti_security_function_owner USING (true)',t);
  EXECUTE format('GRANT SELECT ON cti.%I TO cti_security_function_owner',t);
 END LOOP;
 FOREACH t IN ARRAY ARRAY['users','user_roles','roles','role_permissions','permissions','marking_share_rules'] LOOP
  EXECUTE format('GRANT SELECT ON cti.%I TO cti_security_function_owner',t);
  EXECUTE format('CREATE POLICY v2_internal_security_read ON cti.%I FOR SELECT TO cti_security_function_owner USING (true)',t);
 END LOOP;
END $rls$;

CREATE OR REPLACE FUNCTION cti.v2_actor_id()
RETURNS BIGINT LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT u.id FROM cti.v2_db_actor_bindings b
 JOIN cti.users u ON u.id=b.user_id AND u.is_active IS TRUE
 JOIN cti.organizations o ON o.id=u.organization_id AND o.is_active IS TRUE
 WHERE b.db_role=SESSION_USER::NAME AND b.enabled IS TRUE
$fn$;
ALTER FUNCTION cti.v2_actor_id() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_actor_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id() TO cti_tenant_reader;

CREATE OR REPLACE FUNCTION cti.v2_has_membership(p_actor BIGINT,p_org BIGINT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(
  SELECT 1 FROM cti.v2_org_memberships m
  JOIN cti.organizations o ON o.id=m.organization_id AND o.is_active IS TRUE
  JOIN cti.users u ON u.id=m.user_id AND u.is_active IS TRUE
  WHERE m.user_id=p_actor AND m.organization_id=p_org
    AND m.enabled IS TRUE AND (m.expires_at IS NULL OR m.expires_at>current_timestamp)
 )
$fn$;
ALTER FUNCTION cti.v2_has_membership(BIGINT,BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_has_membership(BIGINT,BIGINT) FROM PUBLIC;
-- Internal helper is intentionally NOT executable by the tenant reader.

CREATE OR REPLACE FUNCTION cti.v2_has_permission(p_actor BIGINT,p_org BIGINT,p_code TEXT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(
  SELECT 1 FROM cti.permissions p
  JOIN cti.role_permissions rp ON rp.permission_id=p.id
  WHERE p.code=p_code AND (
   EXISTS (SELECT 1 FROM cti.v2_org_user_roles ur
           WHERE ur.user_id=p_actor AND ur.organization_id=p_org AND ur.role_id=rp.role_id)
   OR EXISTS (SELECT 1 FROM cti.v2_group_users gu
     JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled IS TRUE
     JOIN cti.v2_group_roles gr ON gr.group_id=gu.group_id
     WHERE gu.user_id=p_actor AND gu.organization_id=p_org
       AND gr.role_id=rp.role_id)
  )
 )
$fn$;
ALTER FUNCTION cti.v2_has_permission(BIGINT,BIGINT,TEXT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_has_permission(BIGINT,BIGINT,TEXT) FROM PUBLIC;
-- Internal helper is intentionally NOT executable by the tenant reader.

-- Marking rules: canonical STIX payload, fail-closed for invalid/unknown markings.
CREATE OR REPLACE FUNCTION cti.v2_marking_allowed(
 p_version BIGINT,p_actor BIGINT,p_org BIGINT,p_cross BOOLEAN)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_payload JSONB; v_ref TEXT; v_rule RECORD; v_gm JSONB;
BEGIN
 SELECT payload INTO v_payload FROM cti.stix_object_versions WHERE version_id=p_version;
 IF NOT FOUND THEN RETURN FALSE; END IF;
 IF (v_payload ? 'object_marking_refs' AND jsonb_typeof(v_payload->'object_marking_refs')<>'array')
 OR (v_payload ? 'granular_markings' AND jsonb_typeof(v_payload->'granular_markings')<>'array') THEN RETURN FALSE; END IF;
 FOR v_gm IN SELECT value FROM jsonb_array_elements(
     CASE WHEN jsonb_typeof(v_payload->'granular_markings')='array' THEN v_payload->'granular_markings' ELSE '[]'::jsonb END)
 LOOP
  IF jsonb_typeof(v_gm)<>'object' THEN RETURN FALSE; END IF;
  IF NOT (v_gm ? 'marking_ref') AND NOT (v_gm ? 'lang') THEN RETURN FALSE; END IF;
  IF v_gm ? 'marking_ref' AND jsonb_typeof(v_gm->'marking_ref')<>'string' THEN RETURN FALSE; END IF;
 END LOOP;
 IF EXISTS (SELECT 1 FROM jsonb_array_elements(
      CASE WHEN jsonb_typeof(v_payload->'object_marking_refs')='array' THEN v_payload->'object_marking_refs' ELSE '[]'::jsonb END) AS e(v)
      WHERE jsonb_typeof(e.v)<>'string') THEN RETURN FALSE; END IF;
 FOR v_ref IN
  SELECT value FROM jsonb_array_elements_text(
      CASE WHEN jsonb_typeof(v_payload->'object_marking_refs')='array' THEN v_payload->'object_marking_refs' ELSE '[]'::jsonb END)
  UNION
  SELECT gm.value->>'marking_ref' FROM jsonb_array_elements(
      CASE WHEN jsonb_typeof(v_payload->'granular_markings')='array' THEN v_payload->'granular_markings' ELSE '[]'::jsonb END) AS gm(value)
  WHERE gm.value ? 'marking_ref'
 LOOP
  SELECT * INTO v_rule FROM cti.marking_share_rules WHERE marking_ref=v_ref;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF p_cross AND v_rule.cross_org_allowed IS DISTINCT FROM TRUE THEN RETURN FALSE; END IF;
  IF v_rule.marking_kind='tlp' AND v_rule.tlp_label='TLP:CLEAR' THEN CONTINUE; END IF;
  IF NOT EXISTS(
    SELECT 1 FROM cti.v2_marking_clearances x
    WHERE x.user_id=p_actor AND x.organization_id=p_org AND x.marking_ref=v_ref
      AND (x.expires_at IS NULL OR x.expires_at>current_timestamp)
  ) THEN RETURN FALSE; END IF;
 END LOOP;
 RETURN TRUE;
END $fn$;
ALTER FUNCTION cti.v2_marking_allowed(BIGINT,BIGINT,BIGINT,BOOLEAN) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_marking_allowed(BIGINT,BIGINT,BIGINT,BOOLEAN) FROM PUBLIC;
-- Internal helper is intentionally NOT executable by the tenant reader.

CREATE OR REPLACE FUNCTION cti.v2_member_allowed(p_version BIGINT,p_actor BIGINT,p_org BIGINT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(
   SELECT 1 FROM cti.v2_authorized_members a
   WHERE a.version_id=p_version AND
        (a.expires_at IS NULL OR a.expires_at>current_timestamp) AND
        ((a.member_kind='user' AND a.member_id=p_actor)
         OR (a.member_kind='organization' AND a.member_id=p_org)
         OR (a.member_kind='group' AND EXISTS (
           SELECT 1 FROM cti.v2_group_users gu
           JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled IS TRUE
           WHERE gu.group_id=a.member_id AND gu.user_id=p_actor AND gu.organization_id=p_org
         )))
 )
$fn$;
ALTER FUNCTION cti.v2_member_allowed(BIGINT,BIGINT,BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_member_allowed(BIGINT,BIGINT,BIGINT) FROM PUBLIC;
-- Internal helper is intentionally NOT executable by the tenant reader.

-- All read surfaces ultimately call this single gate.
CREATE OR REPLACE FUNCTION cti.v2_can_read_version(p_version BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor BIGINT; v_owner BIGINT; v_visibility TEXT; v_embargo TIMESTAMPTZ;
 v_org BIGINT; v_cross BOOLEAN; v_scope BOOLEAN; v_restricted BOOLEAN;
BEGIN
 v_actor:=cti.v2_actor_id();
 IF v_actor IS NULL THEN RETURN FALSE; END IF;
 SELECT p.owner_organization_id,p.visibility,p.embargo_until
 INTO v_owner,v_visibility,v_embargo
 FROM cti.object_access_policies p
 JOIN cti.organizations o ON o.id=p.owner_organization_id AND o.is_active IS TRUE
 WHERE p.version_id=p_version;
 IF NOT FOUND THEN RETURN FALSE; END IF;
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
    v_scope := (v_org=v_owner)
       OR (v_visibility='public' AND EXISTS(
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
ALTER FUNCTION cti.v2_can_read_version(BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_can_read_version(BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_can_read_version(BIGINT) TO cti_tenant_reader;

-- Replace legacy high-level readers atomically: no detached fast-path or tenant bypass.
CREATE OR REPLACE FUNCTION cti.can_tenant_read_version(p_version_id BIGINT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_can_read_version(p_version_id)
$fn$;
ALTER FUNCTION cti.can_tenant_read_version(BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.can_tenant_read_version(BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.can_tenant_read_version(BIGINT) TO cti_tenant_reader;

CREATE OR REPLACE FUNCTION cti.current_tenant_org()
RETURNS BIGINT LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT u.organization_id FROM cti.users u WHERE u.id=cti.v2_actor_id()
$fn$;
ALTER FUNCTION cti.current_tenant_org() OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.current_tenant_org() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.current_tenant_org() TO cti_tenant_reader;

CREATE OR REPLACE FUNCTION cti.list_tenant_stix_versions(
 p_oldest_first BOOLEAN DEFAULT FALSE,p_limit INTEGER DEFAULT 50)
RETURNS TABLE(version_id BIGINT,stix_id TEXT,ingested_at TIMESTAMPTZ)
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT v.version_id,v.stix_id,v.ingested_at
 FROM cti.stix_object_versions v
 WHERE cti.v2_can_read_version(v.version_id)
 ORDER BY CASE WHEN coalesce(p_oldest_first,FALSE) THEN v.ingested_at END ASC NULLS LAST,
          CASE WHEN coalesce(p_oldest_first,FALSE) THEN v.version_id END ASC NULLS LAST,
          CASE WHEN NOT coalesce(p_oldest_first,FALSE) THEN v.ingested_at END DESC NULLS LAST,
          CASE WHEN NOT coalesce(p_oldest_first,FALSE) THEN v.version_id END DESC NULLS LAST
 LIMIT LEAST(GREATEST(coalesce(p_limit,50),1),100)
$fn$;
ALTER FUNCTION cti.list_tenant_stix_versions(BOOLEAN,INTEGER) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.list_tenant_stix_versions(BOOLEAN,INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.list_tenant_stix_versions(BOOLEAN,INTEGER) TO cti_tenant_reader;

-- Protection of plain views: view owner must never silently bypass underlying RLS.
ALTER VIEW cti.v_latest_stix_object_versions SET (security_invoker=true);
ALTER VIEW cti.v_unresolved_stix_references SET (security_invoker=true);
GRANT SELECT ON cti.v_latest_stix_object_versions,cti.v_unresolved_stix_references TO cti_tenant_reader;

-- 4. Multi-membership-scoped provenance. Shared STIX never discloses foreign raw documents.
CREATE OR REPLACE FUNCTION cti.v2_can_read_source(p_source BIGINT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(
  SELECT 1 FROM cti.data_sources s
  WHERE s.id=p_source AND s.owner_organization_id IS NOT NULL
    AND cti.v2_has_permission(cti.v2_actor_id(),s.owner_organization_id,'source.document.read')
 )
$fn$;
ALTER FUNCTION cti.v2_can_read_source(BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_can_read_source(BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_can_read_source(BIGINT) TO cti_tenant_reader;
DROP POLICY IF EXISTS rls_tenant_read_data_sources ON cti.data_sources;
CREATE POLICY rls_v2_reader_sources ON cti.data_sources FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_source(id));
DROP POLICY IF EXISTS rls_tenant_read_raw_documents ON cti.raw_documents;
CREATE POLICY rls_v2_reader_raw_documents ON cti.raw_documents FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_source(source_id));
DROP POLICY IF EXISTS rls_tenant_read_collection_runs ON cti.collection_runs;
CREATE POLICY rls_v2_reader_collection_runs ON cti.collection_runs FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_source(source_id));
DROP POLICY IF EXISTS rls_tenant_read_object_sources ON cti.object_sources;
CREATE POLICY rls_v2_reader_object_sources ON cti.object_sources FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_version(version_id) AND EXISTS (
  SELECT 1 FROM cti.raw_documents rd WHERE rd.id=object_sources.document_id
    AND cti.v2_can_read_source(rd.source_id)
 ));


-- TAXII collection browsing respects every active organization membership.
CREATE OR REPLACE FUNCTION cti.can_tenant_read_collection(p_collection_id UUID)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(
  SELECT 1 FROM cti.taxii_collections c
  JOIN cti.taxii_api_roots root ON root.id=c.api_root_id
  JOIN cti.v2_org_memberships m ON m.user_id=cti.v2_actor_id()
  JOIN cti.organizations o ON o.id=m.organization_id AND o.is_active IS TRUE
  WHERE c.id=p_collection_id AND c.enabled IS TRUE AND root.enabled IS TRUE
    AND m.enabled IS TRUE AND (m.expires_at IS NULL OR m.expires_at>current_timestamp)
    AND cti.v2_has_permission(m.user_id,m.organization_id,'taxii.collection.read')
    AND (c.owner_organization_id=m.organization_id OR EXISTS(
      SELECT 1 FROM cti.collection_permissions cp
      WHERE cp.collection_id=c.id AND cp.organization_id=m.organization_id AND cp.can_read IS TRUE))
 )
$fn$;
ALTER FUNCTION cti.can_tenant_read_collection(UUID) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.can_tenant_read_collection(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.can_tenant_read_collection(UUID) TO cti_tenant_reader;

GRANT SELECT ON cti.taxii_peers TO cti_security_function_owner;
CREATE POLICY v2_internal_security_read ON cti.taxii_peers
 FOR SELECT TO cti_security_function_owner USING (true);
CREATE OR REPLACE FUNCTION cti.v2_can_read_peer(p_peer_id BIGINT)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT EXISTS(SELECT 1 FROM cti.taxii_peers p WHERE p.id=p_peer_id
   AND cti.v2_has_permission(cti.v2_actor_id(),p.owner_organization_id,'taxii.collection.read'))
$fn$;
ALTER FUNCTION cti.v2_can_read_peer(BIGINT) OWNER TO cti_security_function_owner;
REVOKE ALL ON FUNCTION cti.v2_can_read_peer(BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_can_read_peer(BIGINT) TO cti_tenant_reader;
DROP POLICY IF EXISTS rls_tenant_read_taxii_peers ON cti.taxii_peers;
CREATE POLICY rls_v2_reader_taxii_peers ON cti.taxii_peers FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_peer(id));
DROP POLICY IF EXISTS rls_tenant_read_taxii_sync_state ON cti.taxii_sync_state;
CREATE POLICY rls_v2_reader_taxii_sync_state ON cti.taxii_sync_state FOR SELECT TO cti_tenant_reader
 USING (cti.v2_can_read_peer(peer_id));

-- The new metadata tables are not directly selectable by tenant readers.
-- Trusted security owners have minimal SELECT; mutators are provisioned separately.


-- The existing TAXII check is retained in full and tightened for v2 authorized members.
GRANT SELECT ON cti.v2_object_restrictions,cti.v2_authorized_members
 TO cti_taxii_function_owner;
CREATE POLICY v2_internal_taxii_read ON cti.v2_object_restrictions
 FOR SELECT TO cti_taxii_function_owner USING (true);
CREATE POLICY v2_internal_taxii_read ON cti.v2_authorized_members
 FOR SELECT TO cti_taxii_function_owner USING (true);
CREATE OR REPLACE FUNCTION cti.is_taxii_export_candidate(p_collection_id uuid, p_version_id bigint, p_recipient_organization_id bigint)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'cti', 'pg_temp'
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM cti.taxii_release_decisions AS d
        JOIN cti.taxii_collections AS col
            ON col.id = d.collection_id
        JOIN cti.taxii_api_roots AS root
            ON root.id = col.api_root_id
        JOIN cti.organizations AS owner_org
            ON owner_org.id = col.owner_organization_id
        JOIN cti.organizations AS recipient
            ON recipient.id = d.recipient_organization_id
        JOIN cti.stix_object_versions AS v
            ON v.version_id = d.version_id
        JOIN cti.object_access_policies AS policy
            ON policy.version_id = d.version_id
        JOIN cti.users AS reviewer
            ON reviewer.id = d.approved_by_user_id
           AND reviewer.organization_id = col.owner_organization_id
           AND reviewer.is_active = TRUE
        WHERE d.collection_id = p_collection_id
          AND d.version_id = p_version_id
          -- v2: restricted containers are never exported to an entire organization
          -- unless the recipient organization is explicitly on the member list.
          AND (
              NOT EXISTS (
                SELECT 1 FROM cti.v2_object_restrictions ar
                WHERE ar.version_id=d.version_id AND ar.enabled IS TRUE
              )
              OR EXISTS (
                SELECT 1 FROM cti.v2_authorized_members am
                WHERE am.version_id=d.version_id AND am.member_kind='organization'
                  AND am.member_id=d.recipient_organization_id
                  AND (am.expires_at IS NULL OR am.expires_at>current_timestamp)
              )
          )
          AND d.recipient_organization_id = p_recipient_organization_id
          AND d.decision = 'approved'
          AND d.tlp_reviewed = TRUE
          AND d.granular_reviewed = TRUE
          AND d.source_license_reviewed = TRUE
          AND d.provenance_reviewed = TRUE
          AND d.approved_at IS NOT NULL
          AND (d.expires_at IS NULL OR d.expires_at > CURRENT_TIMESTAMP)
          AND col.enabled = TRUE
          AND root.enabled = TRUE
          AND owner_org.is_active = TRUE
          AND recipient.is_active = TRUE
          AND col.owner_organization_id = policy.owner_organization_id
          AND policy.redistribution_allowed = TRUE
          AND policy.visibility IN ('public', 'shared')
          AND (policy.embargo_until IS NULL OR policy.embargo_until <= CURRENT_TIMESTAMP)
          -- Onaylayan kullanici gercekten gerekli RBAC yetkisine sahip olmali.
          AND EXISTS (
		  SELECT 1 FROM cti.user_roles AS ur
              JOIN cti.role_permissions AS rp ON rp.role_id = ur.role_id
              JOIN cti.permissions AS perm ON perm.id = rp.permission_id
              WHERE ur.user_id = reviewer.id
                AND perm.code = 'taxii.export.approve'
          )
          -- Koleksiyonun aktif bir nesne-surumu uyeligi olmali.
          AND EXISTS (
              SELECT 1 FROM cti.taxii_collection_objects AS co
              WHERE co.collection_id = d.collection_id
                AND co.version_id = d.version_id
                AND co.removed_at IS NULL
          )
          -- Hedef kurumun koleksiyonu okumaya izni olmali.
          AND EXISTS (
              SELECT 1 FROM cti.collection_permissions AS cp
              WHERE cp.collection_id = d.collection_id
                AND cp.organization_id = d.recipient_organization_id
                AND cp.can_read = TRUE
          )
          -- Shared ise o nesne icin de kurum bazli acik grant gerekir.
          AND (
              policy.visibility = 'public'
              OR EXISTS (
                  SELECT 1 FROM cti.organization_object_grants AS g
                  WHERE g.version_id = d.version_id
                    AND g.organization_id = d.recipient_organization_id
                    AND g.can_read = TRUE
                    AND (g.expires_at IS NULL OR g.expires_at > CURRENT_TIMESTAMP)
              )
          )
          -- ASAMA 24: Kaynaksiz nesneyi, "yasakli kaynak yok" diye
          -- paylasilabilir sayma. En az bir izlenebilir, haklari belgeli
          -- kaynak bulunsun. Bu sadece metadata kontroludur; hukuki onay degildir.
          AND EXISTS (
              SELECT 1
              FROM cti.object_sources AS os
              JOIN cti.raw_documents AS rd ON rd.id = os.document_id
              JOIN cti.data_sources AS ds ON ds.id = rd.source_id
              WHERE os.version_id = d.version_id
                AND ds.redistribution_allowed IS TRUE
                AND NULLIF(BTRIM(ds.license_info), '') IS NOT NULL
          )
          -- Tek bir kaynak bile yeniden dagitimi yasakliyor veya lisans
          -- belgesi eksikse paylasimi reddet. Bilinmeyen = REDDET.
          AND NOT EXISTS (
              SELECT 1
              FROM cti.object_sources AS os
              JOIN cti.raw_documents AS rd ON rd.id = os.document_id
              JOIN cti.data_sources AS ds ON ds.id = rd.source_id
              WHERE os.version_id = d.version_id
                AND (
				ds.redistribution_allowed IS DISTINCT FROM TRUE
                    OR NULLIF(BTRIM(ds.license_info), '') IS NULL
                )
          )
          -- Incelenmemis acik STIX surum cakismasi varsa PAYLASMA.
          AND NOT EXISTS (
              SELECT 1 FROM cti.stix_version_conflicts AS conflict
              WHERE conflict.existing_version_id = d.version_id
                AND conflict.status IN ('open', 'reviewing')
          )
          -- TLP dizileri nesne/array degilse varsayim yapip paylasma.
          AND (
              NOT (v.payload ? 'object_marking_refs')
              OR jsonb_typeof(v.payload->'object_marking_refs') = 'array'
          )
          AND (
              NOT (v.payload ? 'granular_markings')
              OR jsonb_typeof(v.payload->'granular_markings') = 'array'
          )
          -- Isaretlemeleri asil STIX JSON'dan oku: indeks bos kalmis olabilir.
          -- Bilinmeyen veya cross-org izni olmayan HICBIR marking gecemez.
          AND NOT EXISTS (
              SELECT 1
              FROM (
                  SELECT jsonb_array_elements_text(
                      CASE WHEN jsonb_typeof(v.payload->'object_marking_refs') = 'array'
                           THEN v.payload->'object_marking_refs'
                           ELSE '[]'::JSONB END
                  ) AS marking_ref
                  UNION
                  SELECT COALESCE(gm.marking->>'marking_ref', '__unknown_granular_marking__') AS marking_ref
                  FROM jsonb_array_elements(
                      CASE WHEN jsonb_typeof(v.payload->'granular_markings') = 'array'
                           THEN v.payload->'granular_markings'
                           ELSE '[]'::JSONB END
                  ) AS gm(marking)
                  -- 'lang' tek basina dil belirtir, TLP degildir.
                  -- diger bozuk/eksik marking_ref isaretlerini reddet.
                  WHERE NOT (
                      jsonb_typeof(gm.marking) = 'object'
                      AND gm.marking ? 'lang'
                      AND NOT (gm.marking ? 'marking_ref')
                  )
              ) AS refs
			  LEFT JOIN cti.marking_share_rules AS msr
                ON msr.marking_ref = refs.marking_ref
              WHERE NOT (
                  CASE
                      WHEN msr.marking_kind = 'statement' THEN
                          COALESCE(msr.cross_org_allowed, FALSE)
                      WHEN msr.marking_kind = 'tlp'
                           AND msr.tlp_label = 'TLP:CLEAR' THEN
                          COALESCE(msr.cross_org_allowed, FALSE)
                      -- Toplulukta paylasim ancak BELGELENMIS ve onayli hedefe.
                      WHEN msr.marking_kind = 'tlp'
                           AND msr.tlp_label = 'TLP:GREEN' THEN
                          d.tlp_audience_basis = 'community'
                          AND policy.visibility = 'shared'
                          AND NULLIF(BTRIM(d.tlp_audience_evidence), '') IS NOT NULL
                          AND d.tlp_audience_verified_at IS NOT NULL
                          AND d.tlp_audience_verified_at <= d.approved_at
                          AND d.tlp_audience_reviewer_id = d.approved_by_user_id
                      -- Kurumlar arasi TLP:AMBER: sadece belgelenmis musteri,
                      -- korunma ihtiyaci ve acik alici onayi varsa.
                      WHEN msr.marking_kind = 'tlp'
                           AND msr.tlp_label = 'TLP:AMBER' THEN
                          d.tlp_audience_basis = 'client_need_to_know'
                          AND policy.visibility = 'shared'
                          AND NULLIF(BTRIM(d.tlp_audience_evidence), '') IS NOT NULL
                          AND d.tlp_audience_verified_at IS NOT NULL
                          AND d.tlp_audience_verified_at <= d.approved_at
                          AND d.tlp_audience_reviewer_id = d.approved_by_user_id
                      -- RED / AMBER+STRICT / bilinmeyen / kuralsiz: REDDET.
                      ELSE FALSE
                  END
              )
          )
    )
$function$;

ALTER FUNCTION cti.is_taxii_export_candidate(UUID,BIGINT,BIGINT)
 OWNER TO cti_taxii_function_owner;

-- 5. Role and permission catalog. No users/organizations are silently manufactured.
INSERT INTO cti.permissions(code,description) VALUES
 ('stix.object.read','Read STIX version / indexes subject to owner, marking and scope'),
 ('source.document.read','Read own organization source metadata and raw documents'),
 ('stix.object.publish','Approve or revoke common intelligence'),
 ('stix.object.share','Create or revoke organization share grants'),
 ('stix.object.members.manage','Manage restrictive authorized-members records'),
 ('taxii.collection.read','Read permitted TAXII collections'),
 ('taxii.export.approve','Approve externally shared TAXII release')
ON CONFLICT(code) DO NOTHING;

-- Empty roles are created explicitly; no elevated role granted to anyone.
INSERT INTO cti.roles(name,description) VALUES
 ('CTI v2 Viewer','Can view authorized STIX intelligence'),
 ('CTI v2 Analyst','Can view STIX and own organization provenance'),
 ('CTI v2 Org Administrator','Can manage scope and sharing, subject to organization ownership')
ON CONFLICT(name) DO NOTHING;
INSERT INTO cti.role_permissions(role_id,permission_id)
SELECT r.id,p.id FROM cti.roles r JOIN cti.permissions p ON
  (r.name='CTI v2 Viewer' AND p.code='stix.object.read') OR
  (r.name='CTI v2 Analyst' AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read')) OR
  (r.name='CTI v2 Org Administrator' AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read','stix.object.publish','stix.object.share','stix.object.members.manage','taxii.export.approve'))
ON CONFLICT(role_id,permission_id) DO NOTHING;

DO $post$
DECLARE x INT;
BEGIN
 SELECT COUNT(*) INTO x FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='cti' AND c.relkind IN ('r','p');
 IF x <> 43 THEN RAISE EXCEPTION 'Expected 43 tables, found %',x; END IF;
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='cti.v2_db_actor_bindings'::regclass) THEN
    RAISE EXCEPTION 'Actor binding RLS configuration invalid'; END IF;
 IF EXISTS (SELECT 1 FROM cti.v2_db_actor_bindings) THEN RAISE EXCEPTION 'Unexpected actor binding in clean deployment'; END IF;
END $post$;
COMMIT;
-- STOP: Application backend authentication and authorization-management RPCs
-- plus negative end-to-end tests must be completed before production deployment.
