-- Isolated candidate only. Fixed system roles; tenant-scoped read-only custom roles.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regprocedure('cti.v2_lifecycle_maintenance_gate()') IS NULL THEN RAISE EXCEPTION 'Isolated 29.9B required'; END IF;
END $guard$;
ALTER TABLE cti.roles ADD COLUMN v2_custom_org bigint REFERENCES cti.organizations(id),
 ADD COLUMN v2_custom_label text, ADD COLUMN v2_custom_revision uuid,
 ADD COLUMN v2_custom_retired boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT v2_custom_role_shape CHECK ((v2_custom_org IS NULL AND v2_custom_label IS NULL AND v2_custom_revision IS NULL AND NOT v2_custom_retired) OR (v2_custom_org IS NOT NULL AND v2_custom_label IS NOT NULL AND length(btrim(v2_custom_label)) BETWEEN 1 AND 128 AND v2_custom_revision IS NOT NULL));
CREATE UNIQUE INDEX v2_custom_role_label ON cti.roles(v2_custom_org,lower(v2_custom_label)) WHERE v2_custom_org IS NOT NULL;
INSERT INTO cti.permissions(code,description) VALUES('tenant.role.catalog.manage','Manage organization-scoped read-only custom roles');
INSERT INTO cti.roles(name,description) VALUES('CTI v2 Role Catalog Manager','Explicit custom role catalog management; no implicit read or assignment');
INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 Role Catalog Manager' AND p.code='tenant.role.catalog.manage';
CREATE ROLE cti_v2_catalog_rpc_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_catalog_rpc_owner;
GRANT SELECT ON cti.roles,cti.permissions,cti.role_permissions,cti.v2_org_user_roles,cti.v2_groups,cti.v2_group_roles,cti.v2_group_users,cti.v2_authorized_members TO cti_v2_catalog_rpc_owner;
GRANT INSERT(name,description,v2_custom_org,v2_custom_label,v2_custom_revision) ON cti.roles TO cti_v2_catalog_rpc_owner;
GRANT UPDATE(v2_custom_revision,v2_custom_retired) ON cti.roles TO cti_v2_catalog_rpc_owner;
GRANT INSERT(role_id,permission_id),DELETE ON cti.role_permissions TO cti_v2_catalog_rpc_owner;
GRANT INSERT(user_id,organization_id,role_id),DELETE ON cti.v2_org_user_roles TO cti_v2_catalog_rpc_owner;
GRANT INSERT(group_id,role_id),DELETE ON cti.v2_group_roles TO cti_v2_catalog_rpc_owner;
GRANT INSERT(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_catalog_rpc_owner;
GRANT USAGE ON SEQUENCE cti.roles_id_seq,cti.audit_logs_id_seq TO cti_v2_catalog_rpc_owner;
GRANT EXECUTE ON FUNCTION cti.v2_actor_id(),cti.v2_has_membership(bigint,bigint),cti.v2_has_permission(bigint,bigint,text),cti.v2_lifecycle_maintenance_gate(),cti.v2_is_basic_role(bigint) TO cti_v2_catalog_rpc_owner;
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['roles','permissions','role_permissions','v2_org_user_roles','v2_groups','v2_group_roles','v2_group_users','v2_authorized_members'] LOOP
 EXECUTE format('CREATE POLICY v2_catalog_read ON cti.%I FOR SELECT TO cti_v2_catalog_rpc_owner USING (true)',t); END LOOP;
END $pol$;
CREATE POLICY v2_catalog_create ON cti.roles FOR INSERT TO cti_v2_catalog_rpc_owner WITH CHECK(v2_custom_org IS NOT NULL AND NOT v2_custom_retired);
CREATE POLICY v2_catalog_update ON cti.roles FOR UPDATE TO cti_v2_catalog_rpc_owner USING(v2_custom_org IS NOT NULL AND NOT v2_custom_retired) WITH CHECK(v2_custom_org IS NOT NULL);
CREATE POLICY v2_catalog_permission_insert ON cti.role_permissions FOR INSERT TO cti_v2_catalog_rpc_owner WITH CHECK(role_id IN (SELECT id FROM cti.roles WHERE v2_custom_org IS NOT NULL AND NOT v2_custom_retired) AND permission_id IN (SELECT id FROM cti.permissions WHERE code IN ('stix.object.read','source.document.read','taxii.collection.read')));
CREATE POLICY v2_catalog_permission_delete ON cti.role_permissions FOR DELETE TO cti_v2_catalog_rpc_owner USING(role_id IN (SELECT id FROM cti.roles WHERE v2_custom_org IS NOT NULL AND NOT v2_custom_retired));
CREATE POLICY v2_catalog_direct_insert ON cti.v2_org_user_roles FOR INSERT TO cti_v2_catalog_rpc_owner WITH CHECK(EXISTS (SELECT 1 FROM cti.roles r WHERE r.id=role_id AND r.v2_custom_org=organization_id AND NOT r.v2_custom_retired));
CREATE POLICY v2_catalog_direct_delete ON cti.v2_org_user_roles FOR DELETE TO cti_v2_catalog_rpc_owner USING(EXISTS (SELECT 1 FROM cti.roles r WHERE r.id=role_id AND r.v2_custom_org=organization_id));
CREATE POLICY v2_catalog_group_insert ON cti.v2_group_roles FOR INSERT TO cti_v2_catalog_rpc_owner WITH CHECK(EXISTS (SELECT 1 FROM cti.roles r JOIN cti.v2_groups g ON g.organization_id=r.v2_custom_org WHERE r.id=role_id AND g.id=group_id AND NOT r.v2_custom_retired AND g.enabled));
CREATE POLICY v2_catalog_group_delete ON cti.v2_group_roles FOR DELETE TO cti_v2_catalog_rpc_owner USING(EXISTS (SELECT 1 FROM cti.roles r JOIN cti.v2_groups g ON g.organization_id=r.v2_custom_org WHERE r.id=role_id AND g.id=group_id));
CREATE POLICY v2_catalog_audit ON cti.audit_logs FOR INSERT TO cti_v2_catalog_rpc_owner WITH CHECK(actor_kind='user' AND event_status='success' AND action IN ('iam.catalog.create','iam.catalog.replace','iam.catalog.retire','iam.custom.grant','iam.custom.revoke'));
-- Scope is checked on effective permission as defense in depth, not just on assignment.
CREATE OR REPLACE FUNCTION cti.v2_has_permission(p_actor bigint,p_org bigint,p_code text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(
 SELECT 1 FROM cti.permissions p JOIN cti.role_permissions rp ON rp.permission_id=p.id JOIN cti.roles r ON r.id=rp.role_id
 WHERE p.code=p_code AND (r.v2_custom_org IS NULL OR (r.v2_custom_org=p_org AND NOT r.v2_custom_retired AND p.code IN ('stix.object.read','source.document.read','taxii.collection.read')))
 AND (EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur WHERE ur.user_id=p_actor AND ur.organization_id=p_org AND ur.role_id=r.id)
 OR EXISTS(SELECT 1 FROM cti.v2_group_users gu JOIN cti.v2_groups g ON g.id=gu.group_id AND g.enabled AND g.organization_id=gu.organization_id JOIN cti.v2_group_roles gr ON gr.group_id=g.id WHERE gu.user_id=p_actor AND gu.organization_id=p_org AND gr.role_id=r.id)))
$fn$;
-- The existing helper can recognize custom read roles for membership removal/group member management.
CREATE OR REPLACE FUNCTION cti.v2_is_basic_role(p_id bigint) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT coalesce((SELECT CASE WHEN r.v2_custom_org IS NOT NULL THEN NOT r.v2_custom_retired AND EXISTS(SELECT 1 FROM cti.role_permissions rp WHERE rp.role_id=r.id) AND NOT EXISTS(SELECT 1 FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id AND p.code NOT IN ('stix.object.read','source.document.read','taxii.collection.read'))
 WHEN r.name='CTI v2 Viewer' THEN (SELECT array_agg(p.code ORDER BY p.code COLLATE "C") FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id)=ARRAY['stix.object.read']
 WHEN r.name='CTI v2 Analyst' THEN (SELECT array_agg(p.code ORDER BY p.code COLLATE "C") FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id)=ARRAY['source.document.read','stix.object.read','taxii.collection.read'] ELSE false END FROM cti.roles r WHERE r.id=p_id),false)
$fn$;
-- Prevent bypass via old role assignment API or legacy global assignments. Applies to direct writes too.
CREATE FUNCTION cti.v2_custom_assignment_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE r cti.roles%ROWTYPE; org bigint;
BEGIN
 SELECT * INTO r FROM cti.roles WHERE id=NEW.role_id;
 IF r.v2_custom_org IS NULL THEN RETURN NEW; END IF;
 IF TG_TABLE_NAME='user_roles' THEN RAISE EXCEPTION 'Custom role requires organization scope' USING ERRCODE='42501';
 ELSIF TG_TABLE_NAME='v2_org_user_roles' THEN org:=NEW.organization_id;
 ELSE SELECT organization_id INTO org FROM cti.v2_groups WHERE id=NEW.group_id; END IF;
 IF r.v2_custom_retired OR org IS DISTINCT FROM r.v2_custom_org THEN RAISE EXCEPTION 'Custom role scope denied' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $fn$;
ALTER FUNCTION cti.v2_custom_assignment_guard() OWNER TO cti_v2_catalog_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_custom_assignment_guard() FROM PUBLIC;
CREATE TRIGGER v2_custom_scope BEFORE INSERT OR UPDATE ON cti.v2_org_user_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_custom_assignment_guard();
CREATE TRIGGER v2_custom_scope BEFORE INSERT OR UPDATE ON cti.v2_group_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_custom_assignment_guard();
CREATE TRIGGER v2_custom_scope BEFORE INSERT OR UPDATE ON cti.user_roles FOR EACH ROW EXECUTE FUNCTION cti.v2_custom_assignment_guard();
CREATE FUNCTION cti.v2_manage_custom_role(p_org bigint,p_role bigint,p_action text,p_label text,p_codes text[],p_revision uuid,p_reason text,p_request uuid) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; rid bigint; previous uuid; new_revision uuid:=gen_random_uuid(); old_codes text[]; direct_removed bigint:=0; group_removed bigint:=0;
BEGIN
 IF p_org IS NULL OR p_action IS NULL OR p_action NOT IN ('create','replace','retire') OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
 a:=cti.v2_actor_id();
 IF a IS NULL OR cti.v2_has_permission(a,p_org,'tenant.role.catalog.manage') IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
 IF p_action IN ('create','replace') THEN
  IF p_codes IS NULL OR array_ndims(p_codes) IS DISTINCT FROM 1 OR cardinality(p_codes) NOT BETWEEN 1 AND 3 OR array_position(p_codes,NULL) IS NOT NULL OR NOT p_codes <@ ARRAY['stix.object.read','source.document.read','taxii.collection.read'] OR cardinality(p_codes)<>(SELECT count(DISTINCT x) FROM unnest(p_codes) x) OR (SELECT count(*) FROM cti.permissions WHERE code=ANY(p_codes))<>cardinality(p_codes) THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
 ELSE IF p_codes IS NOT NULL THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF; END IF;
 IF p_action='create' THEN
  IF p_role IS NOT NULL OR p_revision IS NOT NULL OR nullif(btrim(p_label),'') IS NULL OR length(btrim(p_label))>128 THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
  INSERT INTO cti.roles(name,description,v2_custom_org,v2_custom_label,v2_custom_revision) VALUES('CTI custom '||gen_random_uuid()::text,'Organization-scoped custom read role',p_org,btrim(p_label),new_revision) ON CONFLICT DO NOTHING RETURNING id INTO rid;
  IF rid IS NULL THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
 ELSE
  IF p_role IS NULL OR p_revision IS NULL OR p_label IS NOT NULL THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
  SELECT id,v2_custom_revision INTO rid,previous FROM cti.roles WHERE id=p_role AND v2_custom_org=p_org AND NOT v2_custom_retired FOR UPDATE;
  IF NOT FOUND OR previous IS DISTINCT FROM p_revision THEN RAISE EXCEPTION 'Catalog denied' USING ERRCODE='42501'; END IF;
  SELECT array_agg(p.code ORDER BY p.code COLLATE "C") INTO old_codes FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=rid;
  IF p_action='replace' AND old_codes IS NOT NULL AND old_codes @> p_codes AND old_codes <@ p_codes THEN RAISE EXCEPTION 'Catalog unchanged' USING ERRCODE='42501'; END IF;
  DELETE FROM cti.v2_org_user_roles WHERE role_id=rid; GET DIAGNOSTICS direct_removed=ROW_COUNT;
  DELETE FROM cti.v2_group_roles WHERE role_id=rid; GET DIAGNOSTICS group_removed=ROW_COUNT;
  DELETE FROM cti.role_permissions WHERE role_id=rid;
  UPDATE cti.roles SET v2_custom_revision=new_revision,v2_custom_retired=(p_action='retire') WHERE id=rid;
 END IF;
 IF p_action<>'retire' THEN INSERT INTO cti.role_permissions(role_id,permission_id) SELECT rid,id FROM cti.permissions WHERE code=ANY(p_codes); END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,p_org,'iam.catalog.'||p_action,'role',rid::text,'success',p_request,jsonb_build_object('reason',p_reason,'old_revision',previous,'new_revision',new_revision,'previous_codes',old_codes,'codes',p_codes,'direct_removed',direct_removed,'group_removed',group_removed));
 RETURN rid;
END $fn$;
CREATE FUNCTION cti.v2_review_custom_role(p_org bigint,p_role bigint) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint:=cti.v2_actor_id(); result jsonb;
BEGIN
 IF a IS NULL OR NOT (cti.v2_has_permission(a,p_org,'tenant.role.catalog.manage') OR cti.v2_has_permission(a,p_org,'tenant.role.assign.basic') OR cti.v2_has_permission(a,p_org,'tenant.group.manage.basic')) THEN RAISE EXCEPTION 'Catalog review denied' USING ERRCODE='42501'; END IF;
 SELECT jsonb_build_object('role_id',r.id,'label',r.v2_custom_label,'revision',r.v2_custom_revision,'retired',r.v2_custom_retired,'codes',coalesce((SELECT jsonb_agg(p.code ORDER BY p.code) FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id),'[]'::jsonb)) INTO result FROM cti.roles r WHERE r.id=p_role AND r.v2_custom_org=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'Catalog review denied' USING ERRCODE='42501'; END IF;
 RETURN result;
END $fn$;
CREATE FUNCTION cti.v2_assign_custom_role(p_org bigint,p_role bigint,p_revision uuid,p_action text,p_user bigint,p_group bigint,p_reason text,p_request uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE a bigint; kind text; target bigint;
BEGIN
 IF p_org IS NULL OR p_role IS NULL OR p_revision IS NULL OR p_action IS NULL OR p_action NOT IN ('grant','revoke') OR (p_user IS NULL)=(p_group IS NULL) OR p_request IS NULL OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR current_setting('transaction_isolation')<>'read committed' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('cti.iam.lifecycle.gate',0)) THEN RAISE EXCEPTION 'Custom assignment denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('cti.iam.org:'||p_org::text,0));
 IF p_group IS NOT NULL THEN PERFORM pg_advisory_xact_lock(hashtextextended('cti.iam.group:'||p_group::text,0)); END IF;
 a:=cti.v2_actor_id();
 IF a IS NULL OR NOT EXISTS(SELECT 1 FROM cti.roles WHERE id=p_role AND v2_custom_org=p_org AND NOT v2_custom_retired AND v2_custom_revision=p_revision) OR cti.v2_is_basic_role(p_role) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Custom assignment denied' USING ERRCODE='42501'; END IF;
 IF p_user IS NOT NULL THEN
  kind:='user'; target:=p_user;
  IF p_user=a OR cti.v2_has_permission(a,p_org,'tenant.role.assign.basic') IS DISTINCT FROM TRUE OR (p_action='grant' AND cti.v2_has_membership(p_user,p_org) IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'Custom assignment denied' USING ERRCODE='42501'; END IF;
  IF p_action='grant' THEN INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(p_user,p_org,p_role) ON CONFLICT DO NOTHING;
  ELSE DELETE FROM cti.v2_org_user_roles WHERE user_id=p_user AND organization_id=p_org AND role_id=p_role; END IF;
 ELSE
  kind:='group'; target:=p_group;
  IF cti.v2_has_permission(a,p_org,'tenant.group.manage.basic') IS DISTINCT FROM TRUE OR NOT EXISTS(SELECT 1 FROM cti.v2_groups WHERE id=p_group AND organization_id=p_org AND enabled) OR EXISTS(SELECT 1 FROM cti.v2_authorized_members WHERE member_kind='group' AND member_id=p_group) OR EXISTS(SELECT 1 FROM cti.v2_group_roles WHERE group_id=p_group AND NOT cti.v2_is_basic_role(role_id)) OR (p_action='grant' AND EXISTS(SELECT 1 FROM cti.v2_group_users WHERE group_id=p_group AND user_id=a)) THEN RAISE EXCEPTION 'Custom assignment denied' USING ERRCODE='42501'; END IF;
  IF p_action='grant' THEN INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(p_group,p_role) ON CONFLICT DO NOTHING;
  ELSE DELETE FROM cti.v2_group_roles WHERE group_id=p_group AND role_id=p_role; END IF;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'Custom assignment denied' USING ERRCODE='42501'; END IF;
 INSERT INTO cti.audit_logs(actor_user_id,organization_id,action,target_type,target_id,event_status,request_id,metadata) VALUES(a,p_org,'iam.custom.'||p_action,kind,target::text,'success',p_request,jsonb_build_object('reason',p_reason,'role_id',p_role,'role_revision',p_revision));
END $fn$;
ALTER FUNCTION cti.v2_manage_custom_role(bigint,bigint,text,text,text[],uuid,text,uuid) OWNER TO cti_v2_catalog_rpc_owner;
ALTER FUNCTION cti.v2_review_custom_role(bigint,bigint) OWNER TO cti_v2_catalog_rpc_owner;
ALTER FUNCTION cti.v2_assign_custom_role(bigint,bigint,uuid,text,bigint,bigint,text,uuid) OWNER TO cti_v2_catalog_rpc_owner;
REVOKE ALL ON FUNCTION cti.v2_manage_custom_role(bigint,bigint,text,text,text[],uuid,text,uuid),cti.v2_review_custom_role(bigint,bigint),cti.v2_assign_custom_role(bigint,bigint,uuid,text,bigint,bigint,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.v2_manage_custom_role(bigint,bigint,text,text,text[],uuid,text,uuid),cti.v2_review_custom_role(bigint,bigint),cti.v2_assign_custom_role(bigint,bigint,uuid,text,bigint,bigint,text,uuid) TO cti_tenant_reader;

-- Keep old group assignment API restricted to built-in roles.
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
  IF p_user IS NOT NULL OR p_role IS NULL OR p_role NOT IN ('CTI v2 Viewer','CTI v2 Analyst') THEN RAISE EXCEPTION 'Group denied' USING ERRCODE='42501'; END IF;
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

