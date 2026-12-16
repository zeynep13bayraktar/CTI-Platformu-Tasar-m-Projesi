\set ON_ERROR_STOP on
\pset pager off
\echo '4.4.C1 - DEVELOPMENT FIXTURES - NOLOGIN'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
 RAISE EXCEPTION 'Wrong development database'; END IF;
 IF (SELECT count(*) FROM cti.users) <> 1 OR (SELECT count(*) FROM cti.organizations) <> 1
 OR NOT EXISTS(SELECT 1 FROM cti.users WHERE id=1 AND organization_id=1 AND email='demo@example.invalid' AND is_active AND NOT v2_offboarded)
 OR NOT EXISTS(SELECT 1 FROM cti.organizations WHERE id=1 AND is_active AND v2_platform_owner)
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('cti_api_analyst_dev','cti_api_foreign_dev')) THEN
 RAISE EXCEPTION 'Unexpected baseline; do not rerun installation'; END IF;
 IF (SELECT count(*) FROM cti.roles WHERE name IN ('CTI v2 Analyst','CTI v2 Viewer') AND v2_custom_org IS NULL AND NOT v2_custom_retired) <> 2 THEN
 RAISE EXCEPTION 'Unexpected built-in role catalog'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton) THEN
 RAISE EXCEPTION 'MITRE development migration missing'; END IF;
END $guard$;
CREATE ROLE cti_api_analyst_dev NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE cti_api_foreign_dev NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT cti_tenant_reader TO cti_api_analyst_dev, cti_api_foreign_dev;
-- Reserved development-only IDs; do not advance production identity sequences.
INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE
VALUES (900000000441,'CTI 4.4 isolated development organization',true,false);
INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES
(900000000441,1,'analyst@example.invalid','cti-4.4-dev-analyst',true),
(900000000442,900000000441,'foreign@example.invalid','cti-4.4-dev-foreign',true);
INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES
(900000000441,1,true),(900000000442,900000000441,true);
INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid)
SELECT rolname, CASE rolname WHEN 'cti_api_analyst_dev' THEN 900000000441 ELSE 900000000442 END,true,oid
FROM pg_roles WHERE rolname IN ('cti_api_analyst_dev','cti_api_foreign_dev');
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
SELECT 900000000441,1,id FROM cti.roles WHERE name='CTI v2 Analyst';
INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id)
SELECT 900000000442,900000000441,id FROM cti.roles WHERE name='CTI v2 Viewer';
DO $test$
BEGIN
 IF (SELECT array_agg(code ORDER BY code COLLATE "C") FROM cti.permissions WHERE cti.v2_has_permission(900000000441,1,code)) IS DISTINCT FROM ARRAY['source.document.read','stix.object.read','taxii.collection.read']::text[]
 OR (SELECT array_agg(code ORDER BY code COLLATE "C") FROM cti.permissions WHERE cti.v2_has_permission(900000000442,900000000441,code)) IS DISTINCT FROM ARRAY['stix.object.read']::text[]
 OR cti.v2_has_permission(900000000442,1,'stix.object.read') IS DISTINCT FROM false THEN
 RAISE EXCEPTION 'Fixture permissions mismatch'; END IF;
END $test$;
SET SESSION AUTHORIZATION cti_api_analyst_dev;
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000441::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass) THEN RAISE EXCEPTION 'Analyst identity/RLS mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION cti_api_foreign_dev;
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 900000000442::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass) OR EXISTS(SELECT 1 FROM cti.stix_object_versions) THEN RAISE EXCEPTION 'Foreign identity/RLS mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
SELECT u.id,u.organization_id,u.email,b.db_role,r.rolcanlogin,b.db_role_oid=r.oid AS oid_matches
FROM cti.users u JOIN cti.v2_db_actor_bindings b ON b.user_id=u.id JOIN pg_roles r ON r.rolname=b.db_role ORDER BY u.id;
COMMIT;
\echo 'C1 PASS - TEST FIXTURES COMMITTED - NEW ROLES NOLOGIN'
