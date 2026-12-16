\set ON_ERROR_STOP on
\pset pager off
\echo '4.7.C - CONTROLLED CROSS ORGANIZATION SHARING - ROLLBACK ONLY'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='120s';
SET LOCAL search_path=pg_catalog,cti,pg_temp;
SET LOCAL row_security=on;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432'
 OR session_user<>'postgres' OR current_user<>'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
 RAISE EXCEPTION 'Wrong development database'; END IF;
 IF to_regprocedure('cti.v2_auth_self_access_dev()') IS NULL
 OR to_regclass('cti.v2_mitre_review_gate_dev') IS NULL THEN
 RAISE EXCEPTION 'Required development migrations missing'; END IF;
 IF (SELECT count(*) FROM cti.v2_db_actor_bindings b JOIN pg_roles r ON r.rolname=b.db_role AND r.oid=b.db_role_oid
 JOIN cti.users u ON u.id=b.user_id AND u.is_active AND NOT u.v2_offboarded
 WHERE b.enabled AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND (b.db_role,b.user_id,u.organization_id) IN
 (('cti_api_demo_login',1,1),('cti_api_analyst_dev',900000000441,1),('cti_api_foreign_dev',900000000442,900000000441)))<>3
 THEN RAISE EXCEPTION 'Expected development actor bindings missing'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton)
 OR (SELECT count(*) FROM cti.organizations WHERE id IN (1,900000000441) AND is_active)<>2
 THEN RAISE EXCEPTION 'Expected gate or organization missing'; END IF;
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))
 THEN RAISE EXCEPTION 'Reserved fixture identifiers already present'; END IF;
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE ingested_at>=clock_timestamp())
 THEN RAISE EXCEPTION 'Unexpected future ingestion timestamps; cannot test latest list'; END IF;
END $guard$;
LOCK TABLE cti.stix_objects,cti.stix_object_versions,cti.object_access_policies IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE cti.v2_mitre_review_gate_dev IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE cti.organization_object_grants,cti.object_markings,cti.marking_share_rules IN SHARE ROW EXCLUSIVE MODE;
-- A missing MITRE sharing rule is the expected 4.3.G baseline, and is fail-closed.
SELECT EXISTS(SELECT 1 FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') AS mitre_rule_exists,
 (SELECT cross_org_allowed FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') AS mitre_cross_org_allowed;
SELECT NOT EXISTS(SELECT 1 FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') AS marking_rule_missing
\gset
SELECT m.user_id,m.organization_id,m.enabled,m.expires_at FROM cti.v2_org_memberships m
 WHERE m.user_id IN (1,900000000441,900000000442) ORDER BY m.user_id,m.organization_id;
SELECT uid,org,cti.v2_has_permission(uid,org,'stix.object.read') AS can_read,
 cti.v2_has_permission(uid,org,'stix.object.share') AS can_share
 FROM (VALUES (1::bigint,1::bigint),(900000000441,1),(900000000442,900000000441)) x(uid,org);
DO $share_guard$ BEGIN
 IF EXISTS (SELECT 1 FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168' AND (cross_org_allowed IS DISTINCT FROM false OR marking_kind IS DISTINCT FROM 'statement'))
 THEN RAISE EXCEPTION 'C01 unexpected MITRE marking sharing rule'; END IF;
 IF EXISTS (SELECT 1 FROM cti.v2_org_memberships WHERE (user_id IN (1,900000000441) AND organization_id<>1) OR (user_id=900000000442 AND organization_id<>900000000441))
 THEN RAISE EXCEPTION 'C01 unexpected secondary membership'; END IF;
 IF EXISTS (SELECT 1 FROM (VALUES (1::bigint,1::bigint),(900000000441,1),(900000000442,900000000441)) x(uid,org) WHERE cti.v2_has_permission(uid,org,'stix.object.read') IS DISTINCT FROM true OR cti.v2_has_permission(uid,org,'stix.object.share') IS DISTINCT FROM false)
 THEN RAISE EXCEPTION 'C01 unexpected read or share permission'; END IF;
 IF EXISTS (SELECT 1 FROM cti.v2_marking_clearances WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168' AND user_id=900000000442 AND organization_id=900000000441 AND (expires_at IS NULL OR expires_at>statement_timestamp()))
 THEN RAISE EXCEPTION 'C01 unexpected active Foreign marking clearance'; END IF;
END $share_guard$;
SELECT (SELECT count(*) FROM cti.organization_object_grants) AS grants,
 (SELECT md5(coalesce(string_agg(row_to_json(g)::text,E'\n' ORDER BY g.version_id,g.organization_id),'')) FROM cti.organization_object_grants g) AS grants_hash,
 (SELECT count(*) FROM cti.object_markings) AS markings,
 (SELECT md5(coalesce(string_agg(row_to_json(r)::text,E'\n' ORDER BY r.marking_ref COLLATE "C"),'')) FROM cti.marking_share_rules r) AS marking_rules_hash,
 (SELECT count(*) FROM cti.audit_logs) AS audit_count
\gset before_
SELECT (SELECT count(*) FROM cti.stix_object_versions) AS versions,
 (SELECT count(*) FROM cti.stix_objects) AS objects,
 (SELECT count(*) FROM cti.object_access_policies) AS policies,
 (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton) AS gate_hash,
 (SELECT count(*) FROM cti.v2_mitre_review_events_dev) AS events
\gset before_
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo C01 PASS - test environment and baseline verified
-- Synthetic unmarked identity objects. Direct fixture insertion, not ingestion testing.
-- Explicit identity values: no nextval() and no sequence reset.
INSERT INTO cti.stix_objects(stix_id,object_type) VALUES ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity'),('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202','identity');
INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at)
OVERRIDING SYSTEM VALUE
SELECT x.vid,x.sid,'identity',jsonb_build_object('id',x.sid,'type','identity','spec_version','2.1',
 'created','2026-01-01T00:00:00.000Z','modified','2026-01-01T00:00:00.000Z',
 'name',x.nm,'identity_class','organization'),
 '2026-01-01T00:00:00.000Z'::timestamptz,'2026-01-01T00:00:00.000Z'::timestamptz,clock_timestamp()
FROM (VALUES (900000000476::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','CTI47C synthetic organization one'),
 (900000000477::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202','CTI47C synthetic organization two')) x(vid,sid,nm);
INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed)
VALUES(900000000476,1,'private',false),(900000000477,900000000441,'private',false);
DO $fixture$ BEGIN
 IF (SELECT count(*) FROM cti.object_access_policies WHERE version_id IN (900000000476,900000000477) AND visibility='private' AND NOT redistribution_allowed)<>2
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id IN (900000000476,900000000477))
 OR EXISTS(SELECT 1 FROM cti.object_sources WHERE version_id IN (900000000476,900000000477))
 OR EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton AND active)
 THEN RAISE EXCEPTION 'Unexpected synthetic policy, provenance or invalidation state'; END IF;
END $fixture$;
\echo C02 PASS - two private synthetic fixtures; MITRE gate invalidated only inside transaction
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C03 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C03 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C03 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C03 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C03 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C03 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C03 PASS - private baseline - each organization sees only its own object
UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=900000000476;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C04 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C04 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C04 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C04 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C04 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C04 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C04 PASS - shared visibility alone does not authorize the other organization
UPDATE cti.object_access_policies SET visibility='private' WHERE version_id=900000000476;
INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read,can_redistribute,granted_by_user_id)
VALUES(900000000476,900000000441,true,false,1);
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C05 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C05 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C05 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C05 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C05 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C05 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C05 PASS - read grant alone does not override private visibility
UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=900000000476;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C06 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C06 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C06 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C06 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C06 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C06 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C06 PASS - explicit shared read grant permits A to foreign organization only
UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=900000000477;
INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read,can_redistribute,granted_by_user_id)
VALUES(900000000477,1,true,false,900000000442);
DO $t$ BEGIN
 IF (SELECT count(*) FROM cti.organization_object_grants WHERE version_id IN (900000000476,900000000477) AND can_read AND NOT can_redistribute AND expires_at IS NULL)<>2
 OR EXISTS(SELECT 1 FROM cti.object_access_policies WHERE version_id IN (900000000476,900000000477) AND redistribution_allowed)
 THEN RAISE EXCEPTION 'Read-only grant mismatch'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C07 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C07 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C07 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C07 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C07 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C07 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C07 PASS - reciprocal explicit read grants; redistribution flags remain false
UPDATE cti.object_access_policies SET embargo_until=clock_timestamp()+interval '1 day' WHERE version_id=900000000476;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C08 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C08 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C08 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C08 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C08 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C08 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C08 PASS - embargo overrides cross-organization read grant, owner unaffected
UPDATE cti.object_access_policies SET embargo_until=NULL WHERE version_id=900000000476;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $deny$ BEGIN
 IF NOT has_function_privilege(current_user,'cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','EXECUTE') THEN RAISE EXCEPTION 'Share RPC not executable by fixture actor'; END IF;
 BEGIN
  PERFORM cti.v2_grant_org_read(900000000476,900000000441,NULL,'CTI47C synthetic unauthorized request',gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized share unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
 BEGIN
  PERFORM cti.v2_revoke_org_grant(900000000476,900000000441,gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized revoke unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
END $deny$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $deny$ BEGIN
 IF NOT has_function_privilege(current_user,'cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','EXECUTE') THEN RAISE EXCEPTION 'Share RPC not executable by fixture actor'; END IF;
 BEGIN
  PERFORM cti.v2_grant_org_read(900000000476,900000000441,NULL,'CTI47C synthetic unauthorized request',gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized share unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
 BEGIN
  PERFORM cti.v2_revoke_org_grant(900000000476,900000000441,gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized revoke unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
END $deny$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $deny$ BEGIN
 IF NOT has_function_privilege(current_user,'cti.v2_grant_org_read(bigint,bigint,timestamp with time zone,text,uuid)','EXECUTE') THEN RAISE EXCEPTION 'Share RPC not executable by fixture actor'; END IF;
 BEGIN
  PERFORM cti.v2_grant_org_read(900000000477,1,NULL,'CTI47C synthetic unauthorized request',gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized share unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
 BEGIN
  PERFORM cti.v2_revoke_org_grant(900000000477,1,gen_random_uuid());
  RAISE EXCEPTION 'Unauthorized revoke unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM <> 'Share denied' THEN RAISE; END IF;
 END;
END $deny$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C09 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C09 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C09 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C09 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint,900000000477::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C09 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C09 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\echo C09 PASS - unauthorized share/revoke RPC denied for all three actors; access unchanged
-- Synthetic payload only; verify the actual baseline (missing or explicit deny rule).
UPDATE cti.stix_object_versions SET payload=payload||jsonb_build_object('object_marking_refs',jsonb_build_array('marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168'::text)) WHERE version_id=900000000477;
INSERT INTO cti.object_markings(version_id,marking_ref) VALUES(900000000477,'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168');
DO $mark$ BEGIN
 IF cti.stix_cross_org_marking_safe(900000000477) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,1,1,true) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,900000000441,1,true) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,900000000442,900000000441,false) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Unexpected marking baseline/decision (foreign clearance may exist)'; END IF;
END $mark$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10 actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10 visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10 actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10 visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10 actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10 visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
\if :marking_rule_missing
 \echo C10a PASS - unknown marking denies cross-organization and uncleared owner reads
 -- Add a temporary explicit deny rule ONLY if none existed at the baseline.
 -- Never change an existing rule. The gate is already inactive inside this transaction.
 INSERT INTO cti.marking_share_rules(marking_ref,marking_kind,cross_org_allowed)
 VALUES ('marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168','statement',false);
 DO $mark$ BEGIN
 IF cti.stix_cross_org_marking_safe(900000000477) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,1,1,true) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,900000000441,1,true) IS DISTINCT FROM false
 OR cti.v2_marking_allowed(900000000477,900000000442,900000000441,false) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Unexpected marking baseline/decision (foreign clearance may exist)'; END IF;
END $mark$;
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10b actor or RLS mismatch: cti_api_demo_login'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10b visibility mismatch: cti_api_demo_login'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10b actor or RLS mismatch: cti_api_analyst_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10b visibility mismatch: cti_api_analyst_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ DECLARE expected bigint[] := ARRAY[900000000476::bigint]; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 THEN RAISE EXCEPTION 'C10b actor or RLS mismatch: cti_api_foreign_dev'; END IF;
 IF coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47c synthetic organization')>0),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR coalesce((SELECT array_agg(version_id ORDER BY version_id) FROM cti.v_latest_stix_object_versions WHERE version_id IN (900000000476,900000000477)),ARRAY[]::bigint[]) IS DISTINCT FROM expected
 OR (SELECT count(*) FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))<>cardinality(expected)
 THEN RAISE EXCEPTION 'C10b visibility mismatch: cti_api_foreign_dev'; END IF;
END $check$;
RESET SESSION AUTHORIZATION;

 \echo C10b PASS - temporary explicit non-cross-org rule denies the same reads
\else
 \echo C10b PASS - existing explicit non-cross-org rule denies reads; no rule inserted
\endif
\echo C10 PASS - marking defeats shared grant; unrelated fixture still readable
ROLLBACK;
-- Verify committed state from a separate read-only transaction.
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT (SELECT count(*) FROM cti.stix_object_versions)=:before_versions
 AND (SELECT count(*) FROM cti.stix_objects)=:before_objects
 AND (SELECT count(*) FROM cti.object_access_policies)=:before_policies
 AND (SELECT count(*) FROM cti.organization_object_grants)=:before_grants
 AND (SELECT md5(coalesce(string_agg(row_to_json(g)::text,E'\n' ORDER BY g.version_id,g.organization_id),'')) FROM cti.organization_object_grants g)=:'before_grants_hash'
 AND (SELECT count(*) FROM cti.object_markings)=:before_markings
 AND (SELECT md5(coalesce(string_agg(row_to_json(r)::text,E'\n' ORDER BY r.marking_ref COLLATE "C"),'')) FROM cti.marking_share_rules r)=:'before_marking_rules_hash'
 AND (SELECT count(*) FROM cti.audit_logs)=:before_audit_count
 AND (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton)=:'before_gate_hash'
 AND (SELECT count(*) FROM cti.v2_mitre_review_events_dev)=:before_events
 AND NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000476,900000000477) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202'))
 AND NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7201','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7202')) AS restored
\gset
\if :restored
 \echo C11 PASS - fixtures removed; grants, markings, marking rule hash, audit counts and MITRE baseline restored
\else
 DO $fail$ BEGIN RAISE EXCEPTION 'Rollback baseline mismatch'; END $fail$;
\endif
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo '4.7.C CONTROLLED CROSS ORGANIZATION SHARING VERIFIED - ROLLBACK ONLY'
