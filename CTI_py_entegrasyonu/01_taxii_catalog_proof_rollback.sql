\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 10 - TAXII CATALOG PROOF - ROLLBACK ONLY'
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
SELECT md5(jsonb_build_array((SELECT count(*) FROM cti.taxii_api_roots),(SELECT count(*) FROM cti.taxii_collections),(SELECT count(*) FROM cti.taxii_collection_objects),(SELECT count(*) FROM cti.collection_permissions),(SELECT count(*) FROM cti.taxii_peers),(SELECT count(*) FROM cti.taxii_sync_state),(SELECT count(*) FROM cti.taxii_release_decisions),(SELECT count(*) FROM cti.stix_objects),(SELECT count(*) FROM cti.stix_object_versions),(SELECT count(*) FROM cti.object_access_policies),(SELECT count(*) FROM cti.v2_mitre_review_events_dev),(SELECT count(*) FROM cti.pipeline_read_grants_dev),(SELECT count(*) FROM cti.pipeline_grant_events_dev),(SELECT count(*) FROM cti.audit_logs),(SELECT jsonb_agg(to_jsonb(g)) FROM cti.v2_mitre_review_gate_dev g),(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id,organization_id,role_id) FROM cti.v2_org_user_roles r))::text) AS baseline \gset
INSERT INTO cti.stix_objects(stix_id,object_type) VALUES ('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7510','identity'),('identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7511','identity');
INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at) OVERRIDING SYSTEM VALUE
SELECT vid,sid,'identity',jsonb_build_object('id',sid,'type','identity','spec_version','2.1','created','2026-01-01T00:00:00.000Z','modified','2026-01-01T00:00:00.000Z','name','CTI10 synthetic identity','identity_class','organization'), '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:00:00Z'::timestamptz,clock_timestamp()
FROM (VALUES (900000000510::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7510'),(900000000511::bigint,'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7511')) x(vid,sid);
INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES (900000000510,1,'private',false),(900000000511,900000000441,'private',false);
INSERT INTO cti.taxii_api_roots(id,path,title,enabled) OVERRIDING SYSTEM VALUE VALUES (900000000520,'/cti10-proof','Synthetic root',true),(900000000521,'/cti10-proof-disabled','Synthetic disabled root',false);
INSERT INTO cti.taxii_collections(id,api_root_id,owner_organization_id,title,enabled) VALUES ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000520,1,'Synthetic own',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7521',900000000520,900000000441,'Synthetic foreign',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7522',900000000521,1,'Synthetic disabled root',true),('6ce4fc49-3f12-4d70-98c4-d2c1f44a7523',900000000520,1,'Synthetic disabled collection',false);
INSERT INTO cti.taxii_collection_objects(id,collection_id,version_id,date_added,removed_at) OVERRIDING SYSTEM VALUE VALUES
(900000000520,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000510,statement_timestamp(),NULL),(900000000521,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000511,statement_timestamp(),NULL),(900000000522,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000510,statement_timestamp(),statement_timestamp()),(900000000523,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7521',900000000511,statement_timestamp(),NULL),(900000000524,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7522',900000000510,statement_timestamp(),NULL),(900000000525,'6ce4fc49-3f12-4d70-98c4-d2c1f44a7523',900000000510,statement_timestamp(),NULL);
\echo 'C110 PASS - synthetic private objects and collections created in transaction only'
SET SESSION AUTHORIZATION cti_api_demo_login;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',0,'memberships',0)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY[]::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>0
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',1,'memberships',1)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7520']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000520]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>1
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',0,'memberships',0)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY[]::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>0
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'C111 PASS - own collection and visible object only; removed, disabled and foreign excluded'
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
SELECT 900000000442,900000000441,id FROM cti.roles WHERE name='CTI v2 Analyst' AND v2_custom_org IS NULL;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',1,'memberships',1)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7521']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000523]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>1
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',1,'memberships',1)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7520']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000520]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>1
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'C112 PASS - two authorized organizations isolated'
INSERT INTO cti.collection_permissions(collection_id,organization_id,can_read,can_write) VALUES ('6ce4fc49-3f12-4d70-98c4-d2c1f44a7520',900000000441,true,false);
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',2,'memberships',2)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7520','6ce4fc49-3f12-4d70-98c4-d2c1f44a7521']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000521,900000000523]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>2
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',1,'memberships',1)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7520']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000520]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>1
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'C113 PASS - collection permission does not grant private object visibility'
UPDATE cti.collection_permissions SET can_read=false WHERE collection_id='6ce4fc49-3f12-4d70-98c4-d2c1f44a7520' AND organization_id=900000000441;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ DECLARE j jsonb; BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.taxii_collections'::regclass) OR NOT row_security_active('cti.taxii_collection_objects'::regclass) OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Actor/RLS mismatch'; END IF;
 SELECT q.result INTO j FROM (WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb)) AS result) q;
 IF j->'totals' IS DISTINCT FROM jsonb_build_object('collections',1,'memberships',1)
 OR ARRAY(SELECT x->>'id' FROM jsonb_array_elements(j->'collections') x ORDER BY x->>'id') IS DISTINCT FROM ARRAY['6ce4fc49-3f12-4d70-98c4-d2c1f44a7521']::text[]
 OR ARRAY(SELECT (x->>'id')::bigint FROM jsonb_array_elements(j->'memberships') x ORDER BY (x->>'id')::bigint) IS DISTINCT FROM ARRAY[900000000523]::bigint[]
 OR (SELECT coalesce(sum((x->>'visible_memberships')::bigint),0) FROM jsonb_array_elements(j->'collections') x)<>1
 THEN RAISE EXCEPTION 'Catalog visibility mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'C114 PASS - collection permission revoke effective'
ROLLBACK;
BEGIN READ ONLY;
SELECT md5(jsonb_build_array((SELECT count(*) FROM cti.taxii_api_roots),(SELECT count(*) FROM cti.taxii_collections),(SELECT count(*) FROM cti.taxii_collection_objects),(SELECT count(*) FROM cti.collection_permissions),(SELECT count(*) FROM cti.taxii_peers),(SELECT count(*) FROM cti.taxii_sync_state),(SELECT count(*) FROM cti.taxii_release_decisions),(SELECT count(*) FROM cti.stix_objects),(SELECT count(*) FROM cti.stix_object_versions),(SELECT count(*) FROM cti.object_access_policies),(SELECT count(*) FROM cti.v2_mitre_review_events_dev),(SELECT count(*) FROM cti.pipeline_read_grants_dev),(SELECT count(*) FROM cti.pipeline_grant_events_dev),(SELECT count(*) FROM cti.audit_logs),(SELECT jsonb_agg(to_jsonb(g)) FROM cti.v2_mitre_review_gate_dev g),(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id,organization_id,role_id) FROM cti.v2_org_user_roles r))::text) = :'baseline' AS unchanged \gset
\if :unchanged
\echo 'C115 PASS - checked baseline unchanged'
\else
DO $$ BEGIN RAISE EXCEPTION 'Baseline mismatch'; END $$;
\endif
ROLLBACK;
\echo 'STAGE 10 TAXII CATALOG SQL PROOF VERIFIED - ROLLBACK ONLY'
