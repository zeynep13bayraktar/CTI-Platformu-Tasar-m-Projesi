\set ON_ERROR_STOP on
\pset pager off
\if :{?install_monitoring}
\else
\set install_monitoring false
\endif
\if :install_monitoring
\else
\echo 'Explicit install_monitoring=true required'
\quit
\endif
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL statement_timeout='60s';
SET LOCAL lock_timeout='3s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong development environment'; END IF;
 IF to_regprocedure('cti.iam_summary_dev()') IS NULL OR to_regprocedure('cti.audit_summary_dev()') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_audit_read_owner_dev') THEN RAISE EXCEPTION 'Missing dependency or already installed'; END IF;
 IF (SELECT count(*) FROM cti.roles)<>8 OR (SELECT count(*) FROM cti.role_permissions)<>16 OR (SELECT count(*) FROM cti.permissions)<>19 OR (SELECT count(*) FROM cti.v2_org_user_roles)<>3 OR (SELECT count(*) FROM cti.v2_org_memberships)<>3 OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests) OR EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) OR EXISTS(SELECT 1 FROM cti.roles WHERE name='CTI v2 Audit Reader') THEN RAISE EXCEPTION 'Unexpected IAM baseline'; END IF;
 IF (SELECT count(*) FROM cti.permissions WHERE code='audit.read')<>1 OR EXISTS(SELECT 1 FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE p.code='audit.read') THEN RAISE EXCEPTION 'Unexpected audit permission baseline'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_class WHERE oid='cti.audit_logs'::regclass AND relrowsecurity AND relforcerowsecurity) THEN RAISE EXCEPTION 'Audit RLS required'; END IF;
 IF (SELECT prosrc FROM pg_proc WHERE oid='cti.v2_privileged_expected(text)'::regprocedure) IS DISTINCT FROM $expected$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage'] END
$expected$ THEN RAISE EXCEPTION 'Existing privileged role definition changed'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate();
END $guard$;
SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) AS fingerprint FROM cti.audit_logs t \gset audit_before_
SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) AS fingerprint FROM cti.v2_org_user_roles t \gset assignments_before_
\echo 'M130 PASS - guarded dev baseline'
CREATE OR REPLACE FUNCTION cti.v2_privileged_expected(p_name text) RETURNS text[]
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'cti', 'pg_temp'
    AS $$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage']
 WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read'] END
$$;

INSERT INTO cti.roles(name,description) VALUES ('CTI v2 Audit Reader','Governed read-only audit metadata; approval required');
INSERT INTO cti.role_permissions(role_id,permission_id)
 SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 Audit Reader' AND p.code='audit.read';
CREATE ROLE cti_audit_read_owner_dev NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_audit_read_owner_dev;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev() TO cti_audit_read_owner_dev;
GRANT SELECT (id,organization_id,actor_kind,event_status,occurred_at,action) ON cti.audit_logs TO cti_audit_read_owner_dev;
CREATE POLICY audit_summary_read_dev ON cti.audit_logs FOR SELECT TO cti_audit_read_owner_dev
 USING (organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'audit.read'=ANY(a.effective_permissions)));
CREATE FUNCTION cti.audit_summary_dev() RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on'
 AS $fn$
 DECLARE org bigint; totals jsonb; recent jsonb;
 BEGIN
 SELECT a.organization_id INTO org FROM cti.v2_auth_self_access_dev() a WHERE 'audit.read'=ANY(a.effective_permissions);
 IF NOT FOUND OR org IS NULL THEN RETURN NULL; END IF;
 IF row_security_active('cti.audit_logs'::regclass) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Audit RLS required'; END IF;
 SELECT jsonb_build_object('total',count(*),'success',count(*) FILTER(WHERE event_status='success'),'failure',count(*) FILTER(WHERE event_status='failure'),'denied',count(*) FILTER(WHERE event_status='denied'),'unknown',count(*) FILTER(WHERE event_status='unknown')) INTO totals FROM cti.audit_logs WHERE organization_id=org;
 SELECT coalesce(jsonb_agg(jsonb_build_object('occurred_at',to_char(x.occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'actor_kind',x.actor_kind,'event_status',x.event_status,'action',CASE WHEN x.action IN ('iam.privileged.request','iam.privileged.approve','iam.privileged.revoke','iam.role.grant','iam.role.revoke','iam.membership.add','iam.membership.remove','stix.object.share','stix.object.share.revoke','taxii.export.approve','taxii.export.revoke','marking.clearance.grant','marking.clearance.revoke') THEN x.action ELSE 'other' END) ORDER BY x.occurred_at DESC,x.id DESC),'[]'::jsonb) INTO recent
 FROM (SELECT id,occurred_at,actor_kind,event_status,action FROM cti.audit_logs WHERE organization_id=org ORDER BY occurred_at DESC,id DESC LIMIT 100) x;
 RETURN jsonb_build_object('organization_id',org,'counts',totals,'recent',recent);
 END $fn$;
ALTER FUNCTION cti.audit_summary_dev() OWNER TO cti_audit_read_owner_dev;
REVOKE ALL ON FUNCTION cti.audit_summary_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.audit_summary_dev() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF cti.audit_summary_dev() IS NOT NULL OR EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_audit_read_owner_dev'::regrole OR member='cti_audit_read_owner_dev'::regrole) OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_audit_read_owner_dev' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit)) THEN RAISE EXCEPTION 'Unsafe audit reader'; END IF;
 IF (SELECT cti.v2_privileged_codes(id) FROM cti.roles WHERE name='CTI v2 Audit Reader') IS DISTINCT FROM ARRAY['audit.read']::text[] THEN RAISE EXCEPTION 'Wrong audit role'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['metadata','actor_ref','actor_user_id','target_id','request_id','retention_until']) x(col) WHERE has_column_privilege('cti_audit_read_owner_dev','cti.audit_logs',x.col,'SELECT')) OR has_table_privilege('cti_audit_read_owner_dev','cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege('cti_audit_read_owner_dev','cti.audit_logs','INSERT,UPDATE') THEN RAISE EXCEPTION 'Excess audit owner ACL'; END IF;
END $acl$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $test$ BEGIN
 IF cti.audit_summary_dev() IS NOT NULL OR has_table_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE') OR pg_has_role(session_user,'cti_audit_read_owner_dev','MEMBER') THEN RAISE EXCEPTION 'Unexpected direct audit access'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $test$ BEGIN
 IF cti.audit_summary_dev() IS NOT NULL OR has_table_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE') OR pg_has_role(session_user,'cti_audit_read_owner_dev','MEMBER') THEN RAISE EXCEPTION 'Unexpected direct audit access'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ BEGIN
 IF cti.audit_summary_dev() IS NOT NULL OR has_table_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE') OR pg_has_role(session_user,'cti_audit_read_owner_dev','MEMBER') THEN RAISE EXCEPTION 'Unexpected direct audit access'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'M131 PASS - baseline denial; narrow ACL; governed role has no assignment'
SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) AS fingerprint FROM cti.audit_logs t \gset audit_after_
SELECT md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) AS fingerprint FROM cti.v2_org_user_roles t \gset assignments_after_
SELECT :'audit_before_fingerprint'=:'audit_after_fingerprint' AND :'assignments_before_fingerprint'=:'assignments_after_fingerprint' AS unchanged \gset
\if :unchanged
\else
DO $$ BEGIN RAISE EXCEPTION 'Audit or assignments changed'; END $$;
\endif
DO $$ BEGIN
 IF (SELECT count(*) FROM cti.roles)<>9 OR (SELECT count(*) FROM cti.role_permissions)<>17 OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests) OR EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) THEN RAISE EXCEPTION 'Unexpected final baseline'; END IF;
END $$;
\echo 'M132 PASS - audit history and assignments unchanged'
COMMIT;
\echo 'STAGE 12 MONITORING DEV INSTALLED - NO AUDIT ROLE ASSIGNMENTS; POSITIVE ACCEPTANCE PENDING'
