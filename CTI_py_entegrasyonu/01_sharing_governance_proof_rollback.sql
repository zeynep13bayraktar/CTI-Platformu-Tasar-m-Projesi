\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 10 - SHARING GOVERNANCE PROOF - ROLLBACK ONLY'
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
ROLLBACK;
BEGIN READ ONLY;
SET LOCAL statement_timeout='60s';
SELECT md5(jsonb_build_array((SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_memberships t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_org_user_roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_authorities t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_privileged_requests t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.roles t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.role_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.object_access_policies t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.organization_object_grants t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.marking_share_rules t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.data_sources t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_api_roots t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collections t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_collection_objects t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.collection_permissions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.taxii_release_decisions t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_read_grants_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.pipeline_grant_events_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_gate_dev t),(SELECT md5(coalesce(string_agg(to_jsonb(t)::text,'|' ORDER BY to_jsonb(t)::text COLLATE "C"),'')) FROM cti.v2_mitre_review_events_dev t),(SELECT count(*) FROM cti.audit_logs),(SELECT count(*) FROM cti.stix_objects),(SELECT count(*) FROM cti.stix_object_versions),(SELECT count(*) FROM cti.raw_documents),(SELECT count(*) FROM cti.object_sources),(SELECT count(*) FROM cti.taxii_peers),(SELECT count(*) FROM cti.taxii_sync_state))::text) = :'baseline' AS unchanged \gset
\if :unchanged
\echo 'G107 PASS - checked baseline unchanged (sequence counters excluded)'
\else
DO $$ BEGIN RAISE EXCEPTION 'Baseline mismatch'; END $$;
\endif
ROLLBACK;
\echo 'STAGE 10 SHARING GOVERNANCE PROOF VERIFIED - ROLLBACK ONLY; NO EXPORT'
