-- 29.9B isolated lifecycle candidate. Do not apply to source.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regclass('cti.v2_foreign_group_consents') IS NULL THEN RAISE EXCEPTION 'Isolated 29.8 candidate required'; END IF;
END $guard$;
ALTER TABLE cti.users ADD COLUMN v2_offboarded boolean NOT NULL DEFAULT false;
ALTER TABLE cti.users ADD CHECK (NOT v2_offboarded OR NOT is_active);
-- Explicit platform-level operator, separate from tenant roles. No login/membership granted here.
CREATE ROLE cti_v2_lifecycle_operator NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE cti_v2_lifecycle_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_lifecycle_owner,cti_v2_lifecycle_operator;
GRANT SELECT(id,organization_id,is_active,v2_offboarded),UPDATE(is_active,v2_offboarded),INSERT(organization_id,email,auth_subject,is_active) ON cti.users TO cti_v2_lifecycle_owner;
GRANT USAGE ON SEQUENCE cti.users_id_seq,cti.audit_logs_id_seq TO cti_v2_lifecycle_owner;
GRANT SELECT(id,is_active) ON cti.organizations TO cti_v2_lifecycle_owner;
GRANT SELECT,DELETE ON cti.v2_org_memberships,cti.user_roles TO cti_v2_lifecycle_owner;
GRANT INSERT(user_id,organization_id) ON cti.v2_org_memberships TO cti_v2_lifecycle_owner;
GRANT SELECT(user_id,enabled),UPDATE(enabled) ON cti.v2_db_actor_bindings TO cti_v2_lifecycle_owner;
GRANT SELECT(member_id,member_kind),DELETE ON cti.v2_authorized_members TO cti_v2_lifecycle_owner;
GRANT SELECT(approved_by_user_id,decision),UPDATE(decision) ON cti.taxii_release_decisions TO cti_v2_lifecycle_owner;
GRANT SELECT(id,v2_review_revision),UPDATE(v2_review_revision) ON cti.v2_groups TO cti_v2_lifecycle_owner;
GRANT SELECT ON cti.v2_group_roles,cti.role_permissions TO cti_v2_lifecycle_owner;
GRANT INSERT(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_lifecycle_owner;
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['users','organizations','v2_org_memberships','user_roles','v2_db_actor_bindings','v2_authorized_members','taxii_release_decisions','v2_groups','v2_group_roles','role_permissions'] LOOP
  EXECUTE format('CREATE POLICY v2_lifecycle_read ON cti.%I FOR SELECT TO cti_v2_lifecycle_owner USING (true)',t);
 END LOOP;
END $pol$;
CREATE POLICY v2_lifecycle_user_update ON cti.users FOR UPDATE TO cti_v2_lifecycle_owner USING (true) WITH CHECK (true);
CREATE POLICY v2_lifecycle_user_create ON cti.users FOR INSERT TO cti_v2_lifecycle_owner WITH CHECK (is_active AND NOT v2_offboarded);
CREATE POLICY v2_lifecycle_membership_delete ON cti.v2_org_memberships FOR DELETE TO cti_v2_lifecycle_owner USING (true);
CREATE POLICY v2_lifecycle_membership_create ON cti.v2_org_memberships FOR INSERT TO cti_v2_lifecycle_owner WITH CHECK (true);
CREATE POLICY v2_lifecycle_legacy_delete ON cti.user_roles FOR DELETE TO cti_v2_lifecycle_owner USING (true);
CREATE POLICY v2_lifecycle_binding_disable ON cti.v2_db_actor_bindings FOR UPDATE TO cti_v2_lifecycle_owner USING (true) WITH CHECK (NOT enabled);
CREATE POLICY v2_lifecycle_am_delete ON cti.v2_authorized_members FOR DELETE TO cti_v2_lifecycle_owner USING (member_kind='user');
CREATE POLICY v2_lifecycle_taxii_revoke ON cti.taxii_release_decisions FOR UPDATE TO cti_v2_lifecycle_owner USING (decision='approved') WITH CHECK (decision='revoked');
CREATE POLICY v2_lifecycle_group_revision ON cti.v2_groups FOR UPDATE TO cti_v2_lifecycle_owner USING (true) WITH CHECK (true);
CREATE POLICY v2_lifecycle_audit ON cti.audit_logs FOR INSERT TO cti_v2_lifecycle_owner WITH CHECK (actor_kind='service' AND event_status='success' AND action IN ('iam.account.create','iam.account.suspend','iam.account.resume','iam.account.offboard','iam.account.reactivate'));
-- Shared gate for ordinary security mutations; exclusive, fail-fast gate for rare maintenance.
-- Existing organization/group/object locks remain in place.
CREATE FUNCTION cti.v2_lifecycle_maintenance_gate() RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock(hashtextextended('cti.iam.lifecycle.gate',0)) THEN
 RAISE EXCEPTION 'Lifecycle maintenance busy or unsupported isolation' USING ERRCODE='42501'; END IF;
END $fn$;
ALTER FUNCTION cti.v2_lifecycle_maintenance_gate() OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_lifecycle_maintenance_gate() FROM PUBLIC;
CREATE FUNCTION cti.v2_create_account(p_org bigint,p_email text,p_subject text,p_reason text,p_request uuid) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_id bigint;
BEGIN
 IF NOT pg_has_role(SESSION_USER,'cti_v2_lifecycle_operator','MEMBER') OR p_request IS NULL OR nullif(btrim(p_email),'') IS NULL OR nullif(btrim(p_subject),'') IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Account create denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
 IF NOT EXISTS(SELECT 1 FROM cti.organizations WHERE id=p_org AND is_active) THEN RAISE EXCEPTION 'Account create denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.users(organization_id,email,auth_subject,is_active) VALUES(p_org,p_email,p_subject,true) RETURNING id INTO v_id;
 INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(v_id,p_org);
 INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) VALUES(p_org,'service','iam.account.create','user',v_id::text,'success',p_request,jsonb_build_object('operator_db_role',SESSION_USER,'reason',p_reason));
 RETURN v_id;
END $fn$;
CREATE FUNCTION cti.v2_manage_account(p_user bigint,p_action text,p_reason text,p_request uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_home bigint; v_active boolean; v_off boolean;
BEGIN
 IF NOT pg_has_role(SESSION_USER,'cti_v2_lifecycle_operator','MEMBER') OR p_request IS NULL OR p_action IS NULL OR p_action NOT IN ('suspend','resume','offboard','reactivate') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
 SELECT organization_id,is_active,v2_offboarded INTO v_home,v_active,v_off FROM cti.users WHERE id=p_user FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 IF p_action='suspend' AND v_active AND NOT v_off THEN
  UPDATE cti.users SET is_active=false WHERE id=p_user;
 ELSIF p_action='resume' AND NOT v_active AND NOT v_off AND EXISTS(SELECT 1 FROM cti.organizations WHERE id=v_home AND is_active) THEN
  UPDATE cti.users SET is_active=true WHERE id=p_user;
 ELSIF p_action='offboard' AND NOT v_off THEN
  UPDATE cti.users SET is_active=false,v2_offboarded=true WHERE id=p_user;
  UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE user_id=p_user AND enabled;
  DELETE FROM cti.v2_authorized_members WHERE member_kind='user' AND member_id=p_user;
  DELETE FROM cti.v2_org_memberships WHERE user_id=p_user;
  DELETE FROM cti.user_roles WHERE user_id=p_user;
  UPDATE cti.taxii_release_decisions SET decision='revoked' WHERE approved_by_user_id=p_user AND decision='approved';
 ELSIF p_action='reactivate' AND NOT v_active AND v_off AND EXISTS(SELECT 1 FROM cti.organizations WHERE id=v_home AND is_active) THEN
  -- No old role, marking, AM, group or identity binding is restored.
  INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(p_user,v_home);
  UPDATE cti.users SET is_active=true,v2_offboarded=false WHERE id=p_user;
 ELSE RAISE EXCEPTION 'Account transition denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) VALUES(v_home,'service','iam.account.'||p_action,'user',p_user::text,'success',p_request,jsonb_build_object('operator_db_role',SESSION_USER,'reason',p_reason,'previous_active',v_active,'previous_offboarded',v_off));
END $fn$;
ALTER FUNCTION cti.v2_create_account(bigint,text,text,text,uuid) OWNER TO cti_v2_lifecycle_owner;
ALTER FUNCTION cti.v2_manage_account(bigint,text,text,uuid) OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_create_account(bigint,text,text,text,uuid),cti.v2_manage_account(bigint,text,text,uuid) FROM PUBLIC,cti_tenant_reader;
GRANT EXECUTE ON FUNCTION cti.v2_create_account(bigint,text,text,text,uuid),cti.v2_manage_account(bigint,text,text,uuid) TO cti_v2_lifecycle_operator;
-- Catalog writes are currently a trusted maintenance operation; invalidate affected reviewed groups.
CREATE FUNCTION cti.v2_catalog_write_gate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
BEGIN
 IF TG_OP='TRUNCATE' THEN RAISE EXCEPTION 'Catalog truncate denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate(); RETURN NULL;
END $fn$;
CREATE FUNCTION cti.v2_catalog_touch_groups() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; b bigint;
BEGIN
 IF TG_TABLE_NAME='role_permissions' THEN
  IF TG_OP<>'INSERT' THEN a:=OLD.role_id; END IF;
  IF TG_OP<>'DELETE' THEN b:=NEW.role_id; END IF;
 ELSIF TG_TABLE_NAME='roles' THEN
  IF NEW.name IS NOT DISTINCT FROM OLD.name THEN RETURN NULL; END IF;
  a:=OLD.id; b:=NEW.id;
 ELSIF TG_TABLE_NAME='permissions' THEN
  IF NEW.code IS NOT DISTINCT FROM OLD.code THEN RETURN NULL; END IF;
  UPDATE cti.v2_groups SET v2_review_revision=gen_random_uuid() WHERE id IN (SELECT gr.group_id FROM cti.v2_group_roles gr JOIN cti.role_permissions rp ON rp.role_id=gr.role_id WHERE rp.permission_id IN (OLD.id,NEW.id));
  RETURN NULL;
 END IF;
 UPDATE cti.v2_groups SET v2_review_revision=gen_random_uuid() WHERE id IN (SELECT group_id FROM cti.v2_group_roles WHERE role_id IN (a,b));
 RETURN NULL;
END $fn$;
ALTER FUNCTION cti.v2_catalog_write_gate() OWNER TO cti_v2_lifecycle_owner;
ALTER FUNCTION cti.v2_catalog_touch_groups() OWNER TO cti_v2_lifecycle_owner;
REVOKE ALL ON FUNCTION cti.v2_catalog_write_gate(),cti.v2_catalog_touch_groups() FROM PUBLIC;
CREATE TRIGGER v2_catalog_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.role_permissions FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_catalog_write_gate();
CREATE TRIGGER v2_catalog_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.roles FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_catalog_write_gate();
CREATE TRIGGER v2_catalog_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti.permissions FOR EACH STATEMENT EXECUTE FUNCTION cti.v2_catalog_write_gate();
CREATE TRIGGER v2_catalog_review AFTER INSERT OR UPDATE OR DELETE ON cti.role_permissions FOR EACH ROW EXECUTE FUNCTION cti.v2_catalog_touch_groups();
CREATE TRIGGER v2_catalog_review AFTER UPDATE OF name ON cti.roles FOR EACH ROW EXECUTE FUNCTION cti.v2_catalog_touch_groups();
CREATE TRIGGER v2_catalog_review AFTER UPDATE OF code ON cti.permissions FOR EACH ROW EXECUTE FUNCTION cti.v2_catalog_touch_groups();
-- Ordinary RPCs use shared gate; definitions are taken verbatim from exact previous migration files except the entry guard.

CREATE OR REPLACE FUNCTION cti.v2_grant_org_read(p_version bigint,p_recipient bigint,p_expires timestamptz,p_review_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_embargo timestamptz; v_now timestamptz:=clock_timestamp();
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

CREATE OR REPLACE FUNCTION cti.v2_revoke_org_grant(p_version bigint,p_recipient bigint,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

CREATE OR REPLACE FUNCTION cti.v2_publish_common(p_version bigint,p_source_evidence text,p_license_evidence text,p_marking_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_embargo timestamptz; v_external boolean; v_now timestamptz:=clock_timestamp();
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

CREATE OR REPLACE FUNCTION cti.v2_revoke_common(p_version bigint,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_external boolean;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

CREATE OR REPLACE FUNCTION cti.v2_replace_authorized_members(p_version bigint,p_members jsonb,p_review text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint; v_owner bigint; v_visibility text; v_external boolean; v_embargo timestamptz;
 v_now timestamptz:=clock_timestamp(); v_item jsonb; v_kind text; v_id bigint; v_expires timestamptz; v_old jsonb; v_new jsonb; v_lock_id bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

CREATE OR REPLACE FUNCTION cti.v2_grant_marking_clearance(p_org bigint,p_user bigint,p_marking text,p_expires timestamptz,p_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_now timestamptz:=clock_timestamp();
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation') <> 'read committed' OR p_org IS NULL THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED and organization required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_marking IS NULL OR p_request IS NULL
 OR p_expires IS NULL OR p_expires<=v_now OR p_expires>v_now+interval '30 days'
 OR nullif(btrim(p_evidence),'') IS NULL OR length(p_evidence)>4000
 OR cti.v2_has_permission(v_actor,p_org,'marking.clearance.manage') IS DISTINCT FROM TRUE
 OR cti.v2_has_permission(p_user,p_org,'stix.object.read') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.marking_share_rules WHERE marking_ref=p_marking AND marking_kind='tlp'
  AND tlp_label IN ('TLP:AMBER','TLP:AMBER+STRICT') AND cross_org_allowed IS FALSE
  AND reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL) THEN
  RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501';
 END IF;
 INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref,expires_at) VALUES(p_user,p_org,p_marking,p_expires)
 ON CONFLICT(user_id,organization_id,marking_ref) DO UPDATE SET expires_at=excluded.expires_at;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'marking.clearance.grant','user',p_user::text,'success',p_request,jsonb_build_object('marking_ref',p_marking,'expires_at',p_expires,'review_evidence',p_evidence));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_revoke_marking_clearance(p_org bigint,p_user bigint,p_marking text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id();
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation') <> 'read committed' OR p_org IS NULL THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED and organization required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_marking IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR cti.v2_has_permission(v_actor,p_org,'marking.clearance.manage') IS DISTINCT FROM TRUE THEN
  RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501';
 END IF;
 DELETE FROM cti.v2_marking_clearances WHERE user_id=p_user AND organization_id=p_org AND marking_ref=p_marking;
 IF NOT FOUND THEN RAISE EXCEPTION 'Marking clearance denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'marking.clearance.revoke','user',p_user::text,'success',p_request,jsonb_build_object('marking_ref',p_marking,'reason',p_reason));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_grant_basic_role(p_org bigint,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_role bigint; v_codes text[]; v_expected text[];
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation') <> 'read committed' OR p_org IS NULL THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED and organization required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_role IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR cti.v2_has_permission(v_actor,p_org,'tenant.role.assign.basic') IS DISTINCT FROM TRUE
 OR cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 CASE p_role WHEN 'CTI v2 Viewer' THEN v_expected:=ARRAY['stix.object.read'];
 WHEN 'CTI v2 Analyst' THEN v_expected:=ARRAY['source.document.read','stix.object.read','taxii.collection.read'];
 ELSE RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END CASE;
 SELECT id INTO v_role FROM cti.roles WHERE name=p_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 SELECT array_agg(p.code ORDER BY p.code COLLATE "C") INTO v_codes FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=v_role;
 IF v_codes IS DISTINCT FROM v_expected THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(p_user,p_org,v_role) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.role.grant','user',p_user::text,'success',p_request,jsonb_build_object('role',p_role,'role_id',v_role,'reason',p_reason));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_revoke_basic_role(p_org bigint,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_role bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation') <> 'read committed' OR p_org IS NULL THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED and organization required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_role IS NULL OR p_request IS NULL
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR p_role NOT IN ('CTI v2 Viewer','CTI v2 Analyst')
 OR cti.v2_has_permission(v_actor,p_org,'tenant.role.assign.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 SELECT id INTO v_role FROM cti.roles WHERE name=p_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 DELETE FROM cti.v2_org_user_roles WHERE user_id=p_user AND organization_id=p_org AND role_id=v_role;
 IF NOT FOUND THEN RAISE EXCEPTION 'IAM role denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.role.revoke','user',p_user::text,'success',p_request,jsonb_build_object('role',p_role,'role_id',v_role,'reason',p_reason));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_manage_secondary_membership(p_org bigint,p_user bigint,p_action text,p_expires timestamptz,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_home bigint; v_old jsonb;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF v_actor IS NULL OR p_org IS NULL OR p_user IS NULL OR p_user=v_actor OR p_request IS NULL
 OR p_action IS NULL OR p_action NOT IN ('add','remove') OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 -- Serialize 29.5B operations per transaction (other migrations not yet coordinated).
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF cti.v2_has_permission(v_actor,p_org,'tenant.membership.manage.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 SELECT organization_id INTO v_home FROM cti.users WHERE id=p_user;
 IF NOT FOUND OR v_home=p_org THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 IF p_action='add' THEN
  IF NOT EXISTS(SELECT 1 FROM cti.users u JOIN cti.organizations o ON o.id=u.organization_id WHERE u.id=p_user AND u.is_active AND o.is_active)
  OR cti.v2_has_membership(p_user,v_home) IS DISTINCT FROM TRUE
  OR (p_expires IS NOT NULL AND (NOT isfinite(p_expires) OR p_expires<=clock_timestamp()))
  OR EXISTS(SELECT 1 FROM cti.v2_org_memberships WHERE user_id=p_user AND organization_id=p_org)
  THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
  INSERT INTO cti.v2_org_memberships(user_id,organization_id,expires_at) VALUES(p_user,p_org,p_expires) ON CONFLICT DO NOTHING;
 ELSE
  IF p_expires IS NOT NULL OR EXISTS(SELECT 1 FROM cti.v2_org_user_roles r WHERE r.user_id=p_user AND r.organization_id=p_org AND NOT cti.v2_is_basic_role(r.role_id))
  OR EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_group_roles gr ON gr.group_id=gu.group_id WHERE gu.user_id=p_user AND gu.organization_id=p_org AND NOT cti.v2_is_basic_role(gr.role_id)) THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
  SELECT to_jsonb(m) INTO v_old FROM cti.v2_org_memberships m WHERE user_id=p_user AND organization_id=p_org;
  DELETE FROM cti.v2_org_memberships WHERE user_id=p_user AND organization_id=p_org;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'Membership denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.membership.'||p_action,'user',p_user::text,'success',p_request,jsonb_build_object('reason',p_reason,'expires_at',p_expires,'previous',v_old));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_create_basic_group(p_org bigint,p_name text,p_reason text,p_request uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_gid bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF v_actor IS NULL OR p_org IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR nullif(btrim(p_name),'') IS NULL OR length(p_name)>128 THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF cti.v2_has_permission(v_actor,p_org,'tenant.group.manage.basic') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_groups(organization_id,name) VALUES(p_org,btrim(p_name)) ON CONFLICT DO NOTHING RETURNING id INTO v_gid;
 IF NOT FOUND THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.group.create','group',v_gid::text,'success',p_request,jsonb_build_object('reason',p_reason,'name',btrim(p_name)));
 RETURN v_gid;
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_manage_basic_group(p_org bigint,p_group bigint,p_action text,p_user bigint,p_role text,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_rid bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF v_actor IS NULL OR p_org IS NULL OR p_group IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR p_action IS NULL OR p_action NOT IN ('add_user','remove_user','grant_role','revoke_role') THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 -- 29.7B2C: do not run security mutations against a transaction-old snapshot.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'IAM denied: READ COMMITTED required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.iam.group:'||p_group::text,0));
 IF cti.v2_has_permission(v_actor,p_org,'tenant.group.manage.basic') IS DISTINCT FROM TRUE
 OR NOT EXISTS(SELECT 1 FROM cti.v2_groups WHERE id=p_group AND organization_id=p_org AND enabled)
 OR EXISTS(SELECT 1 FROM cti.v2_authorized_members WHERE member_kind='group' AND member_id=p_group)
 OR EXISTS(SELECT 1 FROM cti.v2_group_roles WHERE group_id=p_group AND NOT cti.v2_is_basic_role(role_id)) THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 IF p_action IN ('add_user','remove_user') THEN
  IF p_user IS NULL OR p_role IS NOT NULL OR p_user=v_actor THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  IF p_action='add_user' THEN
   IF cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
   INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(p_group,p_org,p_user) ON CONFLICT DO NOTHING;
  ELSE
   DELETE FROM cti.v2_group_users WHERE group_id=p_group AND organization_id=p_org AND user_id=p_user;
  END IF;
 ELSE
  IF p_user IS NOT NULL OR p_role IS NULL THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  SELECT id INTO v_rid FROM cti.roles WHERE name=p_role;
  IF NOT FOUND OR cti.v2_is_basic_role(v_rid) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
  IF p_action='grant_role' THEN
   IF EXISTS(SELECT 1 FROM cti.v2_group_users WHERE group_id=p_group AND user_id=v_actor) THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
   INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(p_group,v_rid) ON CONFLICT DO NOTHING;
  ELSE
   DELETE FROM cti.v2_group_roles WHERE group_id=p_group AND role_id=v_rid;
  END IF;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(v_actor,p_org,'iam.group.'||p_action,'group',p_group::text,'success',p_request,jsonb_build_object('reason',p_reason,'user_id',p_user,'role',p_role,'role_id',v_rid));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_approve_taxii_release(p_collection uuid,p_version bigint,p_recipient bigint,p_expires timestamptz,p_evidence text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_owner bigint; v_revision uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

CREATE OR REPLACE FUNCTION cti.v2_revoke_taxii_release(p_collection uuid,p_version bigint,p_recipient bigint,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_actor bigint:=cti.v2_actor_id(); v_owner bigint;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF v_actor IS NULL OR p_collection IS NULL OR p_version IS NULL OR p_recipient IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('cti.taxii:'||p_version::text,0));
 SELECT col.owner_organization_id INTO v_owner FROM cti.taxii_collections col JOIN cti.object_access_policies p ON p.owner_organization_id=col.owner_organization_id WHERE col.id=p_collection AND p.version_id=p_version;
 IF NOT FOUND OR cti.v2_has_permission(v_actor,v_owner,'taxii.export.approve') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 UPDATE cti.taxii_release_decisions SET decision='revoked' WHERE collection_id=p_collection AND version_id=p_version AND recipient_organization_id=p_recipient AND decision='approved' AND tlp_audience_basis='unverified';
 IF NOT FOUND THEN RAISE EXCEPTION 'Release denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(v_actor,v_owner,'taxii.export.revoke','stix_version',p_version::text,'success',p_request,jsonb_build_object('collection_id',p_collection,'recipient_organization_id',p_recipient,'reason',p_reason));
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_request_foreign_group(p_version bigint,p_group bigint,p_expires timestamptz,p_reason text,p_request uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); src bigint; dst bigint; consent uuid; t timestamptz:=clock_timestamp();
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' OR a IS NULL OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR p_expires IS NULL OR NOT isfinite(p_expires) OR p_expires<=t OR p_expires>t+interval '30 days' THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 SELECT owner_organization_id INTO src FROM cti.object_access_policies WHERE version_id=p_version AND visibility IN ('private','organization') AND NOT redistribution_allowed FOR UPDATE;
 SELECT organization_id INTO dst FROM cti.v2_groups WHERE id=p_group AND enabled;
 IF src IS NULL OR dst IS NULL OR src=dst OR cti.v2_has_permission(a,src,'stix.object.members.manage') IS DISTINCT FROM TRUE OR cti.v2_has_permission(a,src,'stix.object.read') IS DISTINCT FROM TRUE OR cti.stix_cross_org_marking_safe(p_version) IS DISTINCT FROM TRUE OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=p_version AND object_type IN ('report','note','opinion','grouping','incident')) THEN RAISE EXCEPTION 'Consent denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.v2_foreign_group_consents(version_id,source_org,target_org,group_id,requested_by,expires_at) VALUES(p_version,src,dst,p_group,a,p_expires) RETURNING id INTO consent;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,src,'am.foreign.request','group_consent',consent::text,'success',p_request,jsonb_build_object('reason',p_reason,'version_id',p_version,'group_id',p_group));
 RETURN consent;
END $fn$;

CREATE OR REPLACE FUNCTION cti.v2_decide_foreign_group(p_id uuid,p_action text,p_revision uuid,p_reason text,p_request uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); r cti.v2_foreign_group_consents%ROWTYPE; acting_org bigint; t timestamptz;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) OR cti.v2_actor_id() IS NULL THEN RAISE EXCEPTION 'Security mutation denied: lifecycle maintenance or isolation' USING ERRCODE='42501'; END IF;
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

GRANT SELECT ON cti.role_permissions,cti.permissions TO cti_v2_am_rpc_owner;
CREATE POLICY v2_am_catalog_read ON cti.role_permissions FOR SELECT TO cti_v2_am_rpc_owner USING (true);
CREATE POLICY v2_am_catalog_read ON cti.permissions FOR SELECT TO cti_v2_am_rpc_owner USING (true);
CREATE OR REPLACE FUNCTION cti.v2_get_group_review(p_group bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE v_review jsonb; v_actor bigint:=cti.v2_actor_id();
BEGIN
 SELECT jsonb_build_object('group_id',g.id,'organization_id',g.organization_id,'name',g.name,'group_revision',g.v2_review_revision,
  'user_ids',coalesce((SELECT jsonb_agg(u.user_id ORDER BY u.user_id) FROM cti.v2_group_users u WHERE u.group_id=g.id),'[]'::jsonb),
  'role_permissions',coalesce((SELECT jsonb_agg(jsonb_build_object('role_id',gr.role_id,'permission_code',p.code) ORDER BY gr.role_id,p.code) FROM cti.v2_group_roles gr JOIN cti.role_permissions rp ON rp.role_id=gr.role_id JOIN cti.permissions p ON p.id=rp.permission_id WHERE gr.group_id=g.id),'[]'::jsonb),
  'role_ids',coalesce((SELECT jsonb_agg(r.role_id ORDER BY r.role_id) FROM cti.v2_group_roles r WHERE r.group_id=g.id),'[]'::jsonb)) INTO v_review
 FROM cti.v2_groups g JOIN cti.organizations o ON o.id=g.organization_id AND o.is_active
 WHERE g.id=p_group AND g.enabled AND cti.v2_has_permission(v_actor,g.organization_id,'stix.object.members.manage');
 IF NOT FOUND THEN RAISE EXCEPTION 'Group review denied' USING ERRCODE='42501'; END IF;
 RETURN v_review;
END $fn$;
