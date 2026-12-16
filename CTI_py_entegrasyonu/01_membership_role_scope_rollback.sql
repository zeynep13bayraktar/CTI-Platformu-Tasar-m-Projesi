\set ON_ERROR_STOP on
\pset pager off
\echo '4.7.B - MEMBERSHIP AND ROLE SCOPE - ROLLBACK ONLY'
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
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000473,900000000474) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102'))
 OR EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102'))
 THEN RAISE EXCEPTION 'Reserved fixture identifiers already present'; END IF;
 IF EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE ingested_at>=clock_timestamp())
 THEN RAISE EXCEPTION 'Unexpected future ingestion timestamps; cannot test latest list'; END IF;
END $guard$;
LOCK TABLE cti.stix_objects,cti.stix_object_versions,cti.object_access_policies IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE cti.v2_mitre_review_gate_dev IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE cti.v2_org_memberships,cti.v2_org_user_roles,cti.v2_groups,cti.v2_group_users,cti.v2_group_roles IN SHARE ROW EXCLUSIVE MODE;
DO $iam_guard$ BEGIN
 IF EXISTS(SELECT 1 FROM cti.v2_org_memberships WHERE user_id=900000000441 AND organization_id<>1)
 OR EXISTS(SELECT 1 FROM cti.v2_groups WHERE id=900000000475 OR (organization_id=900000000441 AND name='CTI47B temporary viewer group'))
 OR (SELECT count(*) FROM cti.roles WHERE name='CTI v2 Viewer' AND v2_custom_org IS NULL AND NOT v2_custom_retired)<>1
 OR NOT cti.v2_has_permission(900000000441,1,'stix.object.read')
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read')
 THEN RAISE EXCEPTION 'Unexpected analyst or group baseline'; END IF;
END $iam_guard$;
SELECT (SELECT count(*) FROM cti.stix_object_versions) AS versions,
 (SELECT count(*) FROM cti.stix_objects) AS objects,
 (SELECT count(*) FROM cti.object_access_policies) AS policies,
 (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton) AS gate_hash,
 (SELECT count(*) FROM cti.v2_mitre_review_events_dev) AS events
,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_org_memberships x) AS iam0,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_org_user_roles x) AS iam1,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_groups x) AS iam2,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_group_users x) AS iam3,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_group_roles x) AS iam4,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_privileged_requests x) AS iam5,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_authority_proposals x) AS iam6,
 (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_authority_custodians x) AS iam7
\gset before_
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
\echo B01 PASS - test environment and baseline verified
-- Synthetic unmarked identity objects. Direct fixture insertion, not ingestion testing.
-- Explicit identity values: no nextval() and no sequence reset.
INSERT INTO cti.stix_objects(stix_id,object_type) VALUES ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','identity'),('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102','identity');
INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at)
OVERRIDING SYSTEM VALUE
SELECT x.vid,x.sid,'identity',jsonb_build_object('id',x.sid,'type','identity','spec_version','2.1',
 'created','2026-01-01T00:00:00.000Z','modified','2026-01-01T00:00:00.000Z',
 'name',x.nm,'identity_class','organization'),
 '2026-01-01T00:00:00.000Z'::timestamptz,'2026-01-01T00:00:00.000Z'::timestamptz,clock_timestamp()
FROM (VALUES (900000000473::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','CTI47B synthetic organization one'),
 (900000000474::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102','CTI47B synthetic organization two')) x(vid,sid,nm);
INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed)
VALUES(900000000473,1,'private',false),(900000000474,900000000441,'private',false);
DO $fixture$ BEGIN
 IF (SELECT count(*) FROM cti.object_access_policies WHERE version_id IN (900000000473,900000000474) AND visibility='private' AND NOT redistribution_allowed)<>2
 OR EXISTS(SELECT 1 FROM cti.organization_object_grants WHERE version_id IN (900000000473,900000000474))
 OR EXISTS(SELECT 1 FROM cti.object_sources WHERE version_id IN (900000000473,900000000474))
 OR EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton AND active)
 THEN RAISE EXCEPTION 'Unexpected synthetic policy, provenance or invalidation state'; END IF;
END $fixture$;
\echo B02 PASS - two private synthetic fixtures; MITRE gate invalidated only inside transaction
-- A direct role must not be assignable before the corresponding membership exists.
DO $t$ BEGIN
 BEGIN
  INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
  SELECT 900000000441,900000000441,id FROM cti.roles WHERE name='CTI v2 Viewer' AND v2_custom_org IS NULL;
  RAISE EXCEPTION 'Role without membership unexpectedly accepted';
 EXCEPTION WHEN foreign_key_violation THEN
  IF NOT EXISTS(SELECT 1 FROM cti.v2_org_memberships WHERE user_id=900000000441 AND organization_id=1) THEN RAISE; END IF;
 END;
END $t$;
\echo B03 PASS - role assignment without membership rejected
INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES(900000000441,900000000441,true);
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B04 PASS - secondary membership alone grants no STIX access'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B04 PASS - secondary membership alone grants no STIX access'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B04 PASS - secondary membership alone grants no STIX access
INSERT INTO cti.v2_groups(id,organization_id,name,enabled) OVERRIDING SYSTEM VALUE
 VALUES(900000000475,900000000441,'CTI47B temporary viewer group',true);
INSERT INTO cti.v2_group_roles(group_id,role_id)
 SELECT 900000000475,id FROM cti.roles WHERE name='CTI v2 Viewer' AND v2_custom_org IS NULL;
-- A group in another organization cannot be joined using the primary org ID.
DO $t$ BEGIN
 BEGIN
  INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(900000000475,1,900000000441);
  RAISE EXCEPTION 'Group with wrong organization unexpectedly accepted';
 EXCEPTION WHEN foreign_key_violation THEN NULL;
 END;
END $t$;
INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(900000000475,900000000441,900000000441);
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B05 PASS - scoped group role grants secondary read; primary profile unchanged'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM true
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM true
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B05 PASS - scoped group role grants secondary read; primary profile unchanged'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B05 PASS - scoped group role grants secondary read; primary profile unchanged
UPDATE cti.v2_groups SET enabled=false WHERE id=900000000475;
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B06 PASS - disabled group removes secondary read'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B06 PASS - disabled group removes secondary read'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B06 PASS - disabled group removes secondary read
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
 SELECT 900000000441,900000000441,id FROM cti.roles WHERE name='CTI v2 Viewer' AND v2_custom_org IS NULL;
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B07 PASS - scoped direct role grants secondary read'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM true
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM true
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B07 PASS - scoped direct role grants secondary read'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B07 PASS - scoped direct role grants secondary read
UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=900000000441 AND organization_id=900000000441;
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B08 PASS - disabled membership denies read even with direct role'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B08 PASS - disabled membership denies read even with direct role'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B08 PASS - disabled membership denies read even with direct role
UPDATE cti.v2_org_memberships SET enabled=true WHERE user_id=900000000441 AND organization_id=900000000441;
DELETE FROM cti.v2_org_user_roles WHERE user_id=900000000441 AND organization_id=900000000441;
DO $t$ BEGIN
 IF cti.v2_has_membership(900000000441,900000000441) IS DISTINCT FROM true
 OR cti.v2_has_permission(900000000441,900000000441,'stix.object.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,900000000441,'source.document.read') IS DISTINCT FROM false
 OR cti.v2_has_permission(900000000441,1,'source.document.read') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'Membership or role scope mismatch: B09 PASS - direct role removal denies read; primary role unaffected'; END IF;
END $t$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint
 OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_dev() WHERE user_id=900000000441 AND organization_id=1
 AND assigned_roles=ARRAY['CTI v2 Analyst']::text[] AND cardinality(effective_permissions)=3
 AND effective_permissions @> ARRAY['stix.object.read','source.document.read','taxii.collection.read']::text[])
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR (EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id='identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102')) IS DISTINCT FROM false
 OR (EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=900000000474)) IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'Actor RLS or primary profile mismatch: B09 PASS - direct role removal denies read; primary role unaffected'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B09 PASS - direct role removal denies read; primary role unaffected
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)
 THEN RAISE EXCEPTION 'Unrelated actor changed'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $t$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass)
 OR NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000474)
 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=900000000473)
 THEN RAISE EXCEPTION 'Unrelated actor changed'; END IF;
END $t$;
RESET SESSION AUTHORIZATION;
\echo B10 PASS - unrelated actors unchanged
ROLLBACK;
-- Verify committed state from a separate read-only transaction.
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT (SELECT count(*) FROM cti.stix_object_versions)=:before_versions
 AND (SELECT count(*) FROM cti.stix_objects)=:before_objects
 AND (SELECT count(*) FROM cti.object_access_policies)=:before_policies
 AND (SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton)=:'before_gate_hash'
 AND (SELECT count(*) FROM cti.v2_mitre_review_events_dev)=:before_events
 AND NOT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (900000000473,900000000474) OR stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102'))
 AND NOT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id IN ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7101','identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7102'))
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_org_memberships x)=:'before_iam0'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_org_user_roles x)=:'before_iam1'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_groups x)=:'before_iam2'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_group_users x)=:'before_iam3'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_group_roles x)=:'before_iam4'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_privileged_requests x)=:'before_iam5'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_authority_proposals x)=:'before_iam6'
 AND (SELECT md5(coalesce(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text COLLATE "C"),'')) FROM cti.v2_authority_custodians x)=:'before_iam7' AS restored
\gset
\if :restored
 \echo B11 PASS - fixtures removed; IAM fingerprints and MITRE baseline restored
\else
 DO $fail$ BEGIN RAISE EXCEPTION 'Rollback baseline mismatch'; END $fail$;
\endif
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo '4.7.B MEMBERSHIP AND ROLE SCOPE VERIFIED - ROLLBACK ONLY'
