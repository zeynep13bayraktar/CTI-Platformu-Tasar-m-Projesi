\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 10 - GOVERNANCE SUMMARY DEV INSTALL - PRECOMMIT TESTS'
\if :{?install_governance}
\else
\set install_governance false
\endif
\if :install_governance
\else
\quit
\endif
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL statement_timeout = '30s';
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
SET LOCAL row_security = on;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
 RAISE EXCEPTION 'Wrong test environment'; END IF;
END $guard$;

DO $g$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.taxii_api_roots) OR EXISTS(SELECT 1 FROM cti.taxii_collections) OR EXISTS(SELECT 1 FROM cti.taxii_collection_objects) OR EXISTS(SELECT 1 FROM cti.collection_permissions) OR EXISTS(SELECT 1 FROM cti.taxii_peers) OR EXISTS(SELECT 1 FROM cti.taxii_sync_state) OR EXISTS(SELECT 1 FROM cti.taxii_release_decisions) THEN RAISE EXCEPTION 'Expected empty TAXII baseline; inspect before testing'; END IF;
 IF EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) THEN RAISE EXCEPTION 'Existing pipeline grant; stop'; END IF;
END $g$;
DO $g$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests)
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants)
 OR EXISTS(SELECT 1 FROM cti.v2_org_memberships WHERE user_id=900000000442 AND organization_id=1)
 OR (SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed)<>31796
 OR (SELECT count(*) FROM cti.object_access_policies)<>31796
 OR (SELECT count(*) FROM cti.data_sources WHERE NOT redistribution_allowed)<>6
 OR (SELECT count(*) FROM cti.data_sources)<>6
 OR EXISTS(SELECT 1 FROM cti.marking_share_rules WHERE cross_org_allowed)
 THEN RAISE EXCEPTION 'Sharing baseline changed; inspect, do not overwrite'; END IF;
END $g$;
SELECT md5(jsonb_build_array((SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_memberships t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_user_roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_authorities t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_requests t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.role_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.object_access_policies t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.organization_object_grants t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.marking_share_rules t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.data_sources t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_api_roots t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collections t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collection_objects t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.collection_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_release_decisions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_read_grants_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_grant_events_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_gate_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_events_dev t),(SELECT count(*) FROM cti.audit_logs),(SELECT count(*) FROM cti.stix_objects),(SELECT count(*) FROM cti.stix_object_versions),(SELECT count(*) FROM cti.raw_documents),(SELECT count(*) FROM cti.object_sources),(SELECT count(*) FROM cti.taxii_peers),(SELECT count(*) FROM cti.taxii_sync_state))::text) AS baseline \gset
SELECT id AS org_admin_role FROM cti.roles WHERE name='CTI v2 Org Administrator' AND v2_custom_org IS NULL AND NOT v2_custom_retired \gset
SELECT set_config('cti10proof.role_id', :'org_admin_role', true) IS NOT NULL AS test_setting_ok;
\echo 'G100 PASS - development environment and baseline'
-- DEV only. No new IAM permission, no data write API.
DO $new$ BEGIN
 IF to_regprocedure('cti.sharing_governance_summary_dev()') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cti_governance_read_owner_dev') THEN RAISE EXCEPTION 'Already installed; do not rerun'; END IF;
 IF to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL THEN RAISE EXCEPTION 'Missing self access'; END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relname IN ('object_access_policies','organization_object_grants','taxii_collections','collection_permissions','taxii_release_decisions') AND c.relrowsecurity AND c.relforcerowsecurity)<>5 THEN RAISE EXCEPTION 'Required RLS missing'; END IF;
END $new$;
CREATE ROLE cti_governance_read_owner_dev NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_governance_read_owner_dev;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_dev() TO cti_governance_read_owner_dev;
GRANT SELECT (version_id,owner_organization_id,visibility,redistribution_allowed,embargo_until) ON cti.object_access_policies TO cti_governance_read_owner_dev;
CREATE POLICY sharing_summary_read_dev ON cti.object_access_policies FOR SELECT TO cti_governance_read_owner_dev USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE ('stix.object.share' = ANY(a.effective_permissions)) OR ('taxii.export.approve' = ANY(a.effective_permissions))));
GRANT SELECT (version_id,can_read,can_redistribute,granted_at,expires_at) ON cti.organization_object_grants TO cti_governance_read_owner_dev;
CREATE POLICY sharing_summary_read_dev ON cti.organization_object_grants FOR SELECT TO cti_governance_read_owner_dev USING (EXISTS (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=organization_object_grants.version_id AND p.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'stix.object.share' = ANY(a.effective_permissions))));
GRANT SELECT (id,owner_organization_id) ON cti.taxii_collections TO cti_governance_read_owner_dev;
CREATE POLICY sharing_summary_read_dev ON cti.taxii_collections FOR SELECT TO cti_governance_read_owner_dev USING (owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE ('stix.object.share' = ANY(a.effective_permissions)) OR ('taxii.export.approve' = ANY(a.effective_permissions))));
GRANT SELECT (collection_id) ON cti.collection_permissions TO cti_governance_read_owner_dev;
CREATE POLICY sharing_summary_read_dev ON cti.collection_permissions FOR SELECT TO cti_governance_read_owner_dev USING (EXISTS (SELECT 1 FROM cti.taxii_collections c WHERE c.id=collection_permissions.collection_id AND c.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'stix.object.share' = ANY(a.effective_permissions))));
GRANT SELECT (id,collection_id,version_id,decision,approved_at,expires_at) ON cti.taxii_release_decisions TO cti_governance_read_owner_dev;
CREATE POLICY sharing_summary_read_dev ON cti.taxii_release_decisions FOR SELECT TO cti_governance_read_owner_dev USING (EXISTS (SELECT 1 FROM cti.taxii_collections c JOIN cti.object_access_policies p ON p.owner_organization_id=c.owner_organization_id WHERE c.id=taxii_release_decisions.collection_id AND p.version_id=taxii_release_decisions.version_id AND c.owner_organization_id IN (SELECT a.organization_id FROM cti.v2_auth_self_access_dev() a WHERE 'taxii.export.approve' = ANY(a.effective_permissions))));
CREATE FUNCTION cti.sharing_governance_summary_dev() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on'
AS $fn$
DECLARE org bigint; perms text[]; s jsonb; a jsonb;
BEGIN
 SELECT x.organization_id,x.effective_permissions INTO org,perms FROM cti.v2_auth_self_access_dev() x;
 IF NOT FOUND OR org IS NULL OR perms IS NULL THEN RETURN NULL; END IF;
 IF NOT ('stix.object.share'=ANY(perms) OR 'taxii.export.approve'=ANY(perms)) THEN RETURN NULL; END IF;
 IF NOT (row_security_active('cti.object_access_policies'::regclass) AND row_security_active('cti.organization_object_grants'::regclass) AND row_security_active('cti.taxii_collections'::regclass) AND row_security_active('cti.collection_permissions'::regclass) AND row_security_active('cti.taxii_release_decisions'::regclass)) THEN RAISE EXCEPTION 'Governance RLS required'; END IF;
 IF 'stix.object.share'=ANY(perms) THEN
  SELECT jsonb_build_object('policies',count(p.version_id),'private',count(p.version_id) FILTER(WHERE p.visibility='private'),
  'organization',count(p.version_id) FILTER(WHERE p.visibility='organization'),'shared',count(p.version_id) FILTER(WHERE p.visibility='shared'),
  'public',count(p.version_id) FILTER(WHERE p.visibility='public'),'redistribution_allowed',count(p.version_id) FILTER(WHERE p.redistribution_allowed),
  'embargoed',count(p.version_id) FILTER(WHERE p.embargo_until>statement_timestamp())) INTO s
  FROM cti.object_access_policies p WHERE p.owner_organization_id=org;
  s:=s || (SELECT jsonb_build_object('object_grants',count(g.version_id),'read_grants_in_window',count(g.version_id) FILTER(WHERE g.can_read AND g.granted_at<=statement_timestamp() AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())), 'redistribution_grants_in_window',count(g.version_id) FILTER(WHERE g.can_redistribute AND g.granted_at<=statement_timestamp() AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp()))) FROM cti.organization_object_grants g JOIN cti.object_access_policies p ON p.version_id=g.version_id WHERE p.owner_organization_id=org);
  s:=s || (SELECT jsonb_build_object('collection_permissions',count(cp.collection_id)) FROM cti.collection_permissions cp JOIN cti.taxii_collections c ON c.id=cp.collection_id WHERE c.owner_organization_id=org);
 END IF;
 IF 'taxii.export.approve'=ANY(perms) THEN
  SELECT jsonb_build_object('decisions',count(d.id),'pending',count(d.id) FILTER(WHERE d.decision='pending'),'approved',count(d.id) FILTER(WHERE d.decision='approved'),'denied',count(d.id) FILTER(WHERE d.decision='denied'),'revoked',count(d.id) FILTER(WHERE d.decision='revoked'),'approved_in_window',count(d.id) FILTER(WHERE d.decision='approved' AND d.approved_at<=statement_timestamp() AND d.expires_at>statement_timestamp())) INTO a
  FROM cti.taxii_release_decisions d JOIN cti.taxii_collections c ON c.id=d.collection_id JOIN cti.object_access_policies p ON p.version_id=d.version_id WHERE c.owner_organization_id=org AND p.owner_organization_id=org;
 END IF;
 RETURN jsonb_build_object('organization_id',org,'sharing',s,'approvals',a);
END $fn$;
ALTER FUNCTION cti.sharing_governance_summary_dev() OWNER TO cti_governance_read_owner_dev;
REVOKE ALL ON FUNCTION cti.sharing_governance_summary_dev() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.sharing_governance_summary_dev() TO cti_tenant_reader;
DO $acl$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_governance_read_owner_dev'::regrole OR member='cti_governance_read_owner_dev'::regrole) THEN RAISE EXCEPTION 'Unexpected owner membership'; END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) acl WHERE p.oid='cti.sharing_governance_summary_dev()'::regprocedure AND acl.grantee NOT IN ('cti_governance_read_owner_dev'::regrole::oid,'cti_tenant_reader'::regrole::oid)) THEN RAISE EXCEPTION 'Unexpected function ACL'; END IF;
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unbound administrator received summary'; END IF;
END $acl$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'H100 PASS - restricted summary owner and denied baseline'
SAVEPOINT governance_rehearsal;
INSERT INTO cti.stix_objects(stix_id,object_type) VALUES ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7510','identity'),('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7511','identity');
INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at) OVERRIDING SYSTEM VALUE
SELECT vid,sid,'identity',jsonb_build_object('id',sid,'type','identity','spec_version','2.1','created','2026-01-01T00:00:00.000Z','modified','2026-01-01T00:00:00.000Z','name','CTI10 synthetic identity','identity_class','organization'), '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:00:00Z'::timestamptz,clock_timestamp()
FROM (VALUES (900000000510::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7510'),(900000000511::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7511')) x(vid,sid);
INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES (900000000510,1,'private',false),(900000000511,900000000441,'private',false);
INSERT INTO cti.taxii_api_roots(id,path,title,enabled) OVERRIDING SYSTEM VALUE VALUES (900000000520,'/cti10-proof','Synthetic root',true),(900000000521,'/cti10-proof-disabled','Synthetic disabled root',false);
INSERT INTO cti.taxii_collections(id,api_root_id,owner_organization_id,title,enabled) VALUES ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000520,1,'Synthetic own',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7521',900000000520,900000000441,'Synthetic foreign',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7522',900000000521,1,'Synthetic disabled root',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7523',900000000520,1,'Synthetic disabled collection',false);
INSERT INTO cti.taxii_collection_objects(id,collection_id,version_id,date_added,removed_at) OVERRIDING SYSTEM VALUE VALUES
(900000000520,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000510,statement_timestamp(),NULL),(900000000521,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000511,statement_timestamp(),NULL),(900000000522,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000510,statement_timestamp(),statement_timestamp()),(900000000523,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7521',900000000511,statement_timestamp(),NULL),(900000000524,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7522',900000000510,statement_timestamp(),NULL),(900000000525,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7523',900000000510,statement_timestamp(),NULL);
INSERT INTO cti.collection_permissions(collection_id,organization_id,can_read,can_write)
VALUES ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000441,true,false);
-- Test-only source, never real MITRE source. No URL and no network calls.
INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type,enabled,license_info,redistribution_allowed)
OVERRIDING SYSTEM VALUE VALUES (900000000530,1,'CTI10 governance synthetic only','manual',false,'Synthetic test content only; redistribution permitted for fixture',false);
INSERT INTO cti.raw_documents(id,source_id,external_key,raw_text) OVERRIDING SYSTEM VALUE
VALUES (900000000530,900000000530,'cti10-governance-proof','Synthetic fixture; no actual intelligence');
INSERT INTO cti.object_sources(id,version_id,document_id,extraction_method) OVERRIDING SYSTEM VALUE
VALUES (900000000530,900000000510,900000000530,'manual');
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_org_grant(bigint,bigint,uuid)','cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid)','cti.v2_request_privileged_role(bigint,bigint,bigint,timestamp with time zone,text,uuid)']) f(sig) WHERE NOT has_function_privilege(session_user,f.sig,'EXECUTE')) THEN RAISE EXCEPTION 'Expected RPC EXECUTE missing'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.collection_permissions','cti.marking_share_rules','cti.object_access_policies','cti.organization_object_grants','cti.taxii_release_decisions']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected direct policy access'; END IF;
 BEGIN PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,'Synthetic release revoke',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_org_grant(900000000510,900000000441,gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_request_privileged_role(1,900000000441,current_setting('cti10proof.role_id')::bigint,clock_timestamp()+interval '1 hour','Synthetic governance rehearsal',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF (NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.effective_permissions && ARRAY['stix.object.share','taxii.export.approve']::text[])) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Unexpected effective permission'; END IF;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_org_grant(bigint,bigint,uuid)','cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid)','cti.v2_request_privileged_role(bigint,bigint,bigint,timestamp with time zone,text,uuid)']) f(sig) WHERE NOT has_function_privilege(session_user,f.sig,'EXECUTE')) THEN RAISE EXCEPTION 'Expected RPC EXECUTE missing'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.collection_permissions','cti.marking_share_rules','cti.object_access_policies','cti.organization_object_grants','cti.taxii_release_decisions']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected direct policy access'; END IF;
 BEGIN PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,'Synthetic release revoke',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_org_grant(900000000510,900000000441,gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_request_privileged_role(1,900000000441,current_setting('cti10proof.role_id')::bigint,clock_timestamp()+interval '1 hour','Synthetic governance rehearsal',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF (NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.effective_permissions && ARRAY['stix.object.share','taxii.export.approve']::text[])) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Unexpected effective permission'; END IF;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_org_grant(bigint,bigint,uuid)','cti.v2_approve_taxii_release(uuid,bigint,bigint,timestamp with time zone,text,uuid)','cti.v2_revoke_taxii_release(uuid,bigint,bigint,text,uuid)','cti.v2_request_privileged_role(bigint,bigint,bigint,timestamp with time zone,text,uuid)']) f(sig) WHERE NOT has_function_privilege(session_user,f.sig,'EXECUTE')) THEN RAISE EXCEPTION 'Expected RPC EXECUTE missing'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.collection_permissions','cti.marking_share_rules','cti.object_access_policies','cti.organization_object_grants','cti.taxii_release_decisions']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Unexpected direct policy access'; END IF;
 BEGIN PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,'Synthetic release revoke',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_org_grant(900000000510,900000000441,gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_request_privileged_role(1,900000000441,current_setting('cti10proof.role_id')::bigint,clock_timestamp()+interval '1 hour','Synthetic governance rehearsal',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF (NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.effective_permissions && ARRAY['stix.object.share','taxii.export.approve']::text[])) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Unexpected effective permission'; END IF;

END $t$;
RESET SESSION AUTHORIZATION;
\echo 'G101 PASS - existing users denied governance RPC mutations despite EXECUTE'
-- Rehearsal only: the administrator seeds temporary authority rows; this is not the real custodian onboarding workflow.
INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled,expires_at)
VALUES (900000000442,1,true,clock_timestamp()+interval '1 hour');
INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until)
VALUES (1,1,true,true,false,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour'),
(900000000441,1,false,true,false,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour'),
(900000000442,1,false,true,true,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour');
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 BEGIN PERFORM cti.v2_request_privileged_role(1,1,current_setting('cti10proof.role_id')::bigint,clock_timestamp()+interval '1 hour','Self request test',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT cti.v2_request_privileged_role(1,900000000441,current_setting('cti10proof.role_id')::bigint,clock_timestamp()+interval '1 hour','Synthetic governance rehearsal',gen_random_uuid()) AS request_id \gset
RESET SESSION AUTHORIZATION;
SELECT set_config('cti10proof.request_id', :'request_id', true) IS NOT NULL AS test_setting_ok;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 BEGIN PERFORM cti.v2_decide_privileged_role(current_setting('cti10proof.request_id')::uuid,'approve','Synthetic governance rehearsal',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 BEGIN PERFORM cti.v2_decide_privileged_role(current_setting('cti10proof.request_id')::uuid,'approve','Synthetic governance rehearsal',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_decide_privileged_role(current_setting('cti10proof.request_id')::uuid,'approve','Synthetic governance rehearsal',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (EXISTS(SELECT 1 FROM cti.v2_privileged_requests WHERE id=current_setting('cti10proof.request_id')::uuid AND status='approved' AND requested_by=1 AND target_user=900000000441 AND approved_by=900000000442)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Role approval identity mismatch'; END IF;
 IF (cti.v2_has_permission(900000000441,1,'stix.object.share') AND cti.v2_has_permission(900000000441,1,'taxii.export.approve')) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Expected approved permissions missing'; END IF;
END $t$;
\echo 'G102 PASS - three distinct actors; self request and requester/target approval denied'
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF (NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000510)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Private object leaked before grant'; END IF;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF (EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.user_id=900000000441 AND a.organization_id=1 AND ARRAY['stix.object.share','taxii.export.approve']::text[] <@ a.effective_permissions)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Approved access missing'; END IF;
 PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid());
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id=900000000510 AND organization_id=900000000441 AND can_read AND NOT can_redistribute)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Read grant not correctly scoped'; END IF;
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Read grant must not imply export'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000510)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Expected recipient read missing'; END IF;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
\echo 'G103 PASS - read grant works; no redistribution or approval inferred'
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb; BEGIN
 j:=cti.sharing_governance_summary_dev();
 IF j IS NULL OR j->>'organization_id' IS DISTINCT FROM '1' OR j->'sharing' IS DISTINCT FROM '{"policies":31797,"private":31796,"organization":0,"shared":1,"public":0,"redistribution_allowed":0,"embargoed":0,"object_grants":1,"read_grants_in_window":1,"redistribution_grants_in_window":0,"collection_permissions":1}'::jsonb OR j->'approvals' IS DISTINCT FROM '{"decisions":0,"pending":0,"approved":0,"denied":0,"revoked":0,"approved_in_window":0}'::jsonb THEN RAISE EXCEPTION 'Authorized governance summary mismatch'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Recipient cannot see governance'; END IF; END $t$;
RESET SESSION AUTHORIZATION;
\echo 'H101 PASS - authorized own policy counts, foreign policy excluded, recipient denied'

UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=900000000510 AND owner_organization_id=1;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Unlicensed source eligible'; END IF;
END $t$;
UPDATE cti.data_sources SET redistribution_allowed=true WHERE id=900000000530 AND name='CTI10 governance synthetic only';
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Synthetic approved release not eligible'; END IF;
 IF (EXISTS(SELECT 1 FROM cti.taxii_release_decisions WHERE collection_id='6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid AND version_id=900000000510 AND recipient_organization_id=900000000441 AND approved_by_user_id=900000000441 AND decision='approved')) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Approval record missing'; END IF;
 IF ((SELECT count(*) FROM cti.data_sources WHERE id<>900000000530 AND NOT redistribution_allowed)=6 AND (SELECT count(*) FROM cti.object_access_policies WHERE version_id NOT IN (900000000510,900000000511) AND visibility='private' AND NOT redistribution_allowed)=31796) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Real policy changed'; END IF;
END $t$;
\echo 'G104 PASS - source and object policy gates; synthetic approval eligible only after both allow'
SAVEPOINT decision_scope;
INSERT INTO cti.taxii_release_decisions(collection_id,version_id,recipient_organization_id,decision) VALUES
 ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7521',900000000511,1,'pending'),
 ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000511,1,'pending');
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ DECLARE j jsonb; BEGIN
 j:=cti.sharing_governance_summary_dev();
 IF j->'approvals' IS DISTINCT FROM '{"decisions":1,"pending":0,"approved":1,"denied":0,"revoked":0,"approved_in_window":1}'::jsonb OR j->'sharing'->>'redistribution_allowed' IS DISTINCT FROM '1' THEN RAISE EXCEPTION 'Approval scope mismatch'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
ROLLBACK TO SAVEPOINT decision_scope;
RELEASE SAVEPOINT decision_scope;
\echo 'H102 PASS - approved decision counted; foreign and cross-owner decisions excluded'

SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_revoke_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,'Synthetic release revoke',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Revoked approval still eligible'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Synthetic reapproval missing'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_revoke_org_grant(900000000510,900000000441,gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Removed read grant still eligible'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 IF (NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000510)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Recipient retains object visibility after grant revoked'; END IF;

END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Old approval resurrected after grant revision'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'New revision reapproval not eligible'; END IF;
END $t$;
\echo 'G105 PASS - release revoke, read revoke, new grant revision and explicit reapproval'
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 PERFORM cti.v2_decide_privileged_role(current_setting('cti10proof.request_id')::uuid,'revoke','Synthetic governance rehearsal',gen_random_uuid());

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (NOT cti.is_taxii_export_candidate('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Revoked reviewer role still eligible'; END IF;
 IF (EXISTS(SELECT 1 FROM cti.v2_privileged_requests WHERE id=current_setting('cti10proof.request_id')::uuid AND status='revoked')) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Role revoke missing'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint THEN RAISE EXCEPTION 'Actor mismatch'; END IF;
 BEGIN PERFORM cti.v2_grant_org_read(900000000510,900000000441,clock_timestamp()+interval '1 hour','Synthetic test read only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_approve_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,clock_timestamp()+interval '30 minutes','Synthetic fixture only',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_taxii_release('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520'::uuid,900000000510,900000000441,'Synthetic release revoke',gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN PERFORM cti.v2_revoke_org_grant(900000000510,900000000441,gen_random_uuid()); RAISE EXCEPTION 'Unexpected authorization success'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 IF (NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() a WHERE a.effective_permissions && ARRAY['stix.object.share','taxii.export.approve']::text[])) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Revoked permissions remain'; END IF;

END $t$;
RESET SESSION AUTHORIZATION;
DO $t$ BEGIN
 IF (EXISTS(SELECT 1 FROM cti.audit_logs WHERE action='iam.privileged.request' AND target_id=current_setting('cti10proof.request_id')::uuid::text AND actor_user_id=1) AND EXISTS(SELECT 1 FROM cti.audit_logs WHERE action='iam.privileged.approve' AND target_id=current_setting('cti10proof.request_id')::uuid::text AND actor_user_id=900000000442) AND EXISTS(SELECT 1 FROM cti.audit_logs WHERE action='iam.privileged.revoke' AND target_id=current_setting('cti10proof.request_id')::uuid::text AND actor_user_id=900000000442)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Governance audit records missing'; END IF;
 IF (EXISTS(SELECT 1 FROM cti.audit_logs WHERE action='taxii.export.approve' AND target_id='900000000510' AND actor_user_id=900000000441) AND EXISTS(SELECT 1 FROM cti.audit_logs WHERE action='taxii.export.revoke' AND target_id='900000000510' AND actor_user_id=900000000441)) IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Release audit records missing'; END IF;
END $t$;
\echo 'G106 PASS - role revoke invalidates eligibility; governance and release audit records checked'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo 'H103 PASS - same actor denied after privileged role revoke'
ROLLBACK TO SAVEPOINT governance_rehearsal;
RELEASE SAVEPOINT governance_rehearsal;
SET LOCAL statement_timeout='60s';
SELECT md5(jsonb_build_array((SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_memberships t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_user_roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_authorities t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_requests t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.role_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.object_access_policies t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.organization_object_grants t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.marking_share_rules t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.data_sources t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_api_roots t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collections t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collection_objects t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.collection_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_release_decisions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_read_grants_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_grant_events_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_gate_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_events_dev t),(SELECT count(*) FROM cti.audit_logs),(SELECT count(*) FROM cti.stix_objects),(SELECT count(*) FROM cti.stix_object_versions),(SELECT count(*) FROM cti.raw_documents),(SELECT count(*) FROM cti.object_sources),(SELECT count(*) FROM cti.taxii_peers),(SELECT count(*) FROM cti.taxii_sync_state))::text) = :'baseline' AS unchanged \gset
\if :unchanged
\echo 'G107 PASS - checked baseline unchanged (sequence counters excluded)'
\else
DO $$ BEGIN RAISE EXCEPTION 'Baseline mismatch'; END $$;
\endif
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.sharing_governance_summary_dev() IS NOT NULL THEN RAISE EXCEPTION 'Unexpected governance access'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(ARRAY['cti.object_access_policies','cti.organization_object_grants','cti.collection_permissions','cti.taxii_release_decisions','cti.marking_share_rules']) t(tbl) WHERE has_table_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.tbl,'SELECT,INSERT,UPDATE')) THEN RAISE EXCEPTION 'Direct policy access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
DO $final$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.v2_privileged_authorities) OR EXISTS(SELECT 1 FROM cti.v2_privileged_requests) OR EXISTS(SELECT 1 FROM cti.pipeline_read_grants_dev) THEN RAISE EXCEPTION 'Unexpected remaining grants'; END IF;
 IF EXISTS(SELECT 1 FROM pg_auth_members WHERE roleid='cti_governance_read_owner_dev'::regrole OR member='cti_governance_read_owner_dev'::regrole) THEN RAISE EXCEPTION 'Unexpected summary owner membership'; END IF;
END $final$;
COMMIT;
\echo 'STAGE 10 GOVERNANCE SUMMARY DEV INSTALLED - NO PRIVILEGED GRANTS; NO EXPORT'
