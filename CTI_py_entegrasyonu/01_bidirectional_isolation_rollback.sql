\set ON_ERROR_STOP on
\pset pager off
\echo '4.7.A - BIDIRECTIONAL PRIVATE STIX ISOLATION - ROLLBACK ONLY'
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
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000471,900000000472) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002'))
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002'))
 THEN RAISE EXCEPTION 'Reserved fixture identifiers already present'; END IF;
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE ingested_at>=clock_timestamp())
 THEN RAISE EXCEPTION 'Unexpected future ingestion timestamps; cannot test latest list'; END IF;
END $guard$;
LOCK TABLE cti.stix_objects,cti.stix_object_versions,cti.object_access_policies IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE cti.v2_mitre_review_gate_dev IN SHARE ROW EXCLUSIVE MODE;
SELECT (SELECT count(*) FROM cti.stix_object_versions) AS versions,
 (SELECT count(*) FROM cti.stix_objects) AS objects,
 (SELECT count(*) FROM cti.object_access_policies) AS policies,
 (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton) AS gate_hash,
 (SELECT count(*) FROM cti.v2_mitre_review_events_dev) AS events
\gset before_
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo A01 PASS - test environment and baseline verified
-- Synthetic unmarked identity objects. Direct fixture insertion, not ingestion testing.
-- Explicit identity values: no nextval() and no sequence reset.
INSERT INTO cti.stix_objects(stix_id,object_type) VALUES ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','identity'),('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002','identity');
INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at)
OVERRIDING SYSTEM VALUE
SELECT x.vid,x.sid,'identity',jsonb_build_object('id',x.sid,'type','identity','spec_version','2.1',
 'created','2026-01-01T00:00:00.000Z','modified','2026-01-01T00:00:00.000Z',
 'name',x.nm,'identity_class','organization'),
 '2026-01-01T00:00:00.000Z'::timestamptz,'2026-01-01T00:00:00.000Z'::timestamptz,clock_timestamp()
FROM (VALUES (900000000471::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','CTI47A synthetic organization one'),
 (900000000472::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002','CTI47A synthetic organization two')) x(vid,sid,nm);
INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed)
VALUES(900000000471,1,'private',false),(900000000472,900000000441,'private',false);
DO $fixture$ BEGIN
 IF (SELECT count(*) FROM cti.object_access_policies WHERE version_id IN (900000000471,900000000472) AND visibility='private' AND NOT redistribution_allowed)<>2
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id IN (900000000471,900000000472))
 OR EXISTS(SELECT 1 FROM cti.object_sources WHERE version_id IN (900000000471,900000000472))
 OR EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton AND active)
 THEN RAISE EXCEPTION 'Unexpected synthetic policy, provenance or invalidation state'; END IF;
END $fixture$;
\echo A02 PASS - two private synthetic fixtures; MITRE gate invalidated only inside transaction
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $check$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=1 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 THEN RAISE EXCEPTION 'Identity or RLS mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000471 AND payload->>'id'='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000472)
 OR NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 THEN RAISE EXCEPTION 'Direct object/version isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000471,900000000472)) IS DISTINCT FROM ARRAY[900000000471::bigint]
 THEN RAISE EXCEPTION 'List isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions
 WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47a synthetic organization')>0) IS DISTINCT FROM ARRAY[900000000471::bigint]
 THEN RAISE EXCEPTION 'Search isolation mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001' AND version_id=900000000471)
 OR EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 THEN RAISE EXCEPTION 'Latest view isolation mismatch'; END IF;
END $check$;
\echo A03 PASS - cti_api_demo_login: own visible, other hidden, list/detail/search/latest view
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $check$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1 AND 'stix.object.read'=ANY(effective_permissions))
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 THEN RAISE EXCEPTION 'Identity or RLS mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000471 AND payload->>'id'='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000472)
 OR NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 THEN RAISE EXCEPTION 'Direct object/version isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000471,900000000472)) IS DISTINCT FROM ARRAY[900000000471::bigint]
 THEN RAISE EXCEPTION 'List isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions
 WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47a synthetic organization')>0) IS DISTINCT FROM ARRAY[900000000471::bigint]
 THEN RAISE EXCEPTION 'Search isolation mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001' AND version_id=900000000471)
 OR EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 THEN RAISE EXCEPTION 'Latest view isolation mismatch'; END IF;
END $check$;
\echo A03 PASS - cti_api_analyst_dev: own visible, other hidden, list/detail/search/latest view
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $check$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000442 AND organization_id=900000000441 AND 'stix.object.read'=ANY(effective_permissions))
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT row_security_active('cti.stix_objects'::regclass)
 THEN RAISE EXCEPTION 'Identity or RLS mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000472 AND payload->>'id'='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000471)
 OR NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 THEN RAISE EXCEPTION 'Direct object/version isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id IN (900000000471,900000000472)) IS DISTINCT FROM ARRAY[900000000472::bigint]
 THEN RAISE EXCEPTION 'List isolation mismatch'; END IF;
 IF (SELECT array_agg(version_id ORDER BY version_id) FROM cti.stix_object_versions
 WHERE object_type='identity' AND strpos(lower(coalesce(payload->>'name','')),'cti47a synthetic organization')>0) IS DISTINCT FROM ARRAY[900000000472::bigint]
 THEN RAISE EXCEPTION 'Search isolation mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002' AND version_id=900000000472)
 OR EXISTS(SELECT 1 FROM cti.v_latest_stix_object_versions WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001')
 THEN RAISE EXCEPTION 'Latest view isolation mismatch'; END IF;
END $check$;
\echo A03 PASS - cti_api_foreign_dev: own visible, other hidden, list/detail/search/latest view
RESET SESSION AUTHORIZATION;
ROLLBACK;
-- Verify committed state from a separate read-only transaction.
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT (SELECT count(*) FROM cti.stix_object_versions)=:before_versions
 AND (SELECT count(*) FROM cti.stix_objects)=:before_objects
 AND (SELECT count(*) FROM cti.object_access_policies)=:before_policies
 AND (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton)=:'before_gate_hash'
 AND (SELECT count(*) FROM cti.v2_mitre_review_events_dev)=:before_events
 AND NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000471,900000000472) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002'))
 AND NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7001','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7002')) AS restored
\gset
\if :restored
 \echo A04 PASS - fixtures removed; baseline counts and MITRE gate/event state restored
\else
 DO $fail$ BEGIN RAISE EXCEPTION 'Rollback baseline mismatch'; END $fail$;
\endif
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo '4.7.A BIDIRECTIONAL PRIVATE STIX ISOLATION VERIFIED - ROLLBACK ONLY'
