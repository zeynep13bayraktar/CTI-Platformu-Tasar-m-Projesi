\set ON_ERROR_STOP on
\pset pager off
\echo '4.3.G - MITRE LOCAL READ - DEV RENEW (COMMIT)'
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '10min';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
DO $guard$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong test environment'; END IF;
END $guard$;
LOCK TABLE cti.stix_object_versions, cti.object_sources, cti.raw_documents,
 cti.stix_ingestion_items, cti.data_sources, cti.stix_version_conflicts,
 cti.object_access_policies, cti.v2_object_restrictions, cti.marking_share_rules,
 cti.v2_marking_clearances IN SHARE MODE;
LOCK TABLE cti.v2_mitre_local_read_dev, cti.v2_mitre_review_gate_dev IN SHARE ROW EXCLUSIVE MODE;
DO $gcheck$
BEGIN
 IF (SELECT md5(regexp_replace(btrim(prosrc,E' \n\r\t'),'[[:space:]]+',' ','g')) FROM pg_proc WHERE oid='cti.v2_can_read_version(bigint)'::regprocedure) IS DISTINCT FROM '6fd4b186c732c53ae0705d9ff82e1214' THEN RAISE EXCEPTION 'G read function mismatch'; END IF;
 IF (SELECT count(*) FROM pg_trigger WHERE tgname='v2_mitre_invalidate_dev' AND tgfoid='cti.v2_mitre_invalidate_dev()'::regprocedure AND tgenabled='A' AND NOT tgisinternal AND tgtype=62 AND tgrelid IN ('cti.data_sources'::regclass,'cti.raw_documents'::regclass,'cti.object_sources'::regclass,'cti.stix_ingestion_items'::regclass,'cti.stix_object_versions'::regclass,'cti.stix_version_conflicts'::regclass,'cti.marking_share_rules'::regclass)) <> 7 THEN RAISE EXCEPTION 'G invalidation trigger coverage mismatch'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='cti.v2_mitre_review_gate_dev'::regclass AND tgname='v2_mitre_review_event_dev' AND tgfoid='cti.v2_mitre_review_event_dev()'::regprocedure AND tgenabled='A' AND tgtype=21) THEN RAISE EXCEPTION 'G audit trigger missing'; END IF;
 IF (SELECT count(*) FROM pg_class WHERE oid IN ('cti.v2_mitre_local_read_dev'::regclass,'cti.v2_mitre_review_gate_dev'::regclass,'cti.v2_mitre_review_events_dev'::regclass,'cti.stix_object_versions'::regclass,'cti.object_access_policies'::regclass,'cti.marking_share_rules'::regclass,'cti.v2_marking_clearances'::regclass) AND relrowsecurity AND relforcerowsecurity) <> 7 THEN RAISE EXCEPTION 'G RLS flags missing'; END IF;
 IF EXISTS (SELECT 1 FROM pg_class c WHERE c.oid IN ('cti.data_sources'::regclass,'cti.raw_documents'::regclass,'cti.object_sources'::regclass,'cti.stix_ingestion_items'::regclass,'cti.stix_object_versions'::regclass,'cti.stix_version_conflicts'::regclass,'cti.marking_share_rules'::regclass) AND (c.relkind<>'r' OR EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid))) THEN RAISE EXCEPTION 'G partition layout changed'; END IF;
 IF EXISTS (SELECT 1 FROM pg_class c WHERE c.oid IN ('cti.v2_mitre_local_read_dev'::regclass,'cti.v2_mitre_review_gate_dev'::regclass,'cti.v2_mitre_review_events_dev'::regclass) AND (has_table_privilege('cti_api_demo_login',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege('cti_api_demo_login',c.oid,'SELECT,INSERT,UPDATE'))) THEN RAISE EXCEPTION 'G viewer can access review controls'; END IF;
 IF EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid IN ('cti.v2_mitre_invalidate_dev()'::regprocedure,'cti.v2_mitre_review_event_dev()'::regprocedure,'cti.v2_can_read_version(bigint)'::regprocedure) AND (NOT p.prosecdef OR pg_get_userbyid(p.proowner)<>'cti_security_function_owner' OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, cti, pg_temp'])) THEN RAISE EXCEPTION 'G function metadata mismatch'; END IF;
 IF has_function_privilege('cti_api_demo_login','cti.v2_mitre_invalidate_dev()','EXECUTE') OR has_function_privilege('cti_api_demo_login','cti.v2_mitre_review_event_dev()','EXECUTE') THEN RAISE EXCEPTION 'G viewer can execute trigger function'; END IF;
END $gcheck$;
\echo 'P02 source and exact marking preflight'
CREATE TEMP TABLE pilot_source ON COMMIT DROP AS
 SELECT ds.id FROM cti.data_sources ds
 JOIN (VALUES
 (1, 'MITRE ATT&CK TAXII', 'taxii', 'https://attack-taxii.mitre.org/api/v21/'),
(2, 'MITRE ATT&CK enterprise-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json'),
(3, 'MITRE ATT&CK mobile-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/mobile-attack/mobile-attack-20.1.json'),
(4, 'MITRE ATT&CK ics-attack Bundle', 'stix_bundle', 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/ics-attack/ics-attack-20.1.json')
 ) AS e(id,name,source_type,base_url) ON ds.id=e.id AND ds.name=e.name AND ds.source_type=e.source_type AND ds.base_url=e.base_url
 WHERE ds.owner_organization_id=1 AND ds.redistribution_allowed IS FALSE AND encode(sha256(convert_to(btrim(regexp_replace(ds.license_info,'[[:space:]]+',' ','g')),'UTF8')),'hex') = CASE WHEN ds.id=1 THEN
 '1439edd7ba8c518a3b08ed0a67b92662968bdfc48ec67fd5fa773f8ae205656f' ELSE
 'c80a76658e7b6d412fe8778eedcb53379045843cbcd3bed618fd543af601bb79' END;
DO $test$
BEGIN
 IF (SELECT count(*) FROM pg_temp.pilot_source) <> 4 THEN RAISE EXCEPTION 'P02 source metadata mismatch'; END IF;
 IF (SELECT count(*) FROM cti.stix_object_versions WHERE stix_id='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') <> 1 OR NOT EXISTS (
   SELECT 1 FROM cti.stix_object_versions WHERE version_id=26705 AND payload =
   '{"id":"marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168","type":"marking-definition","created":"2017-06-01T00:00:00.000Z","definition":{"statement":"Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."},"spec_version":"2.1","created_by_ref":"identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5","definition_type":"statement"}'::jsonb
 ) THEN RAISE EXCEPTION 'P02 marking definition mismatch'; END IF;
END $test$;
\echo 'P02 PASS'
CREATE TEMP TABLE pilot_target ON COMMIT DROP AS
 SELECT v.version_id, v.payload FROM cti.stix_object_versions v
 WHERE v.payload->'object_marking_refs' ? 'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168';
ALTER TABLE pg_temp.pilot_target ADD PRIMARY KEY(version_id);
CREATE TEMP TABLE pilot_links ON COMMIT DROP AS
 SELECT os.id,os.version_id,os.document_id,os.extraction_method
 FROM cti.object_sources os JOIN pg_temp.pilot_target t ON t.version_id=os.version_id;
CREATE INDEX ON pg_temp.pilot_links(version_id);
CREATE INDEX ON pg_temp.pilot_links(document_id);
\echo 'P03 raw document hash and JSON equality (once per document)'
CREATE TEMP TABLE pilot_docs ON COMMIT DROP AS
 SELECT rd.id, rd.raw_payload,
   COALESCE(rd.content_hash=encode(sha256(convert_to(rd.raw_text,'UTF8')),'hex')
   AND CASE WHEN rd.raw_text IS JSON OBJECT THEN rd.raw_text::jsonb=rd.raw_payload ELSE false END
   AND jsonb_typeof(rd.raw_payload->'objects')='array',false) AS valid
 FROM cti.raw_documents rd JOIN pg_temp.pilot_source s ON s.id=rd.source_id
 JOIN (SELECT DISTINCT document_id FROM pg_temp.pilot_links) l ON l.document_id=rd.id;
SELECT count(*) AS source_documents, count(*) FILTER (WHERE NOT valid) AS invalid_documents FROM pg_temp.pilot_docs;
DO $test$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_temp.pilot_docs WHERE NOT valid) THEN RAISE EXCEPTION 'P03 raw evidence invalid'; END IF;
END $test$;
\echo 'P03 PASS'
-- Expand each raw document only once; item_index in the ingestion table is zero-based.
CREATE TEMP TABLE pilot_raw_items ON COMMIT DROP AS
 SELECT d.id AS document_id, (a.ordinality-1)::integer AS item_index, a.value AS payload
 FROM pg_temp.pilot_docs d CROSS JOIN LATERAL jsonb_array_elements(
 CASE WHEN d.valid THEN d.raw_payload->'objects' ELSE '[]'::jsonb END
 ) WITH ORDINALITY AS a(value,ordinality);
ALTER TABLE pg_temp.pilot_raw_items ADD PRIMARY KEY(document_id,item_index);
ANALYZE pg_temp.pilot_raw_items;
ANALYZE pg_temp.pilot_links;
ANALYZE pg_temp.pilot_target;
\echo 'P04 full provenance and private policy preflight'
CREATE TEMP TABLE pilot_verified_links ON COMMIT DROP AS
 SELECT DISTINCT l.id FROM pg_temp.pilot_links l
 JOIN pg_temp.pilot_target t ON t.version_id=l.version_id
 JOIN cti.stix_ingestion_items i ON i.document_id=l.document_id AND i.imported_version_id=l.version_id
 JOIN pg_temp.pilot_raw_items a ON a.document_id=i.document_id AND a.item_index=i.item_index
 WHERE l.extraction_method='validated_stix_import' AND i.status IN ('imported','duplicate')
 AND i.validated_at IS NOT NULL AND i.candidate_payload=t.payload AND a.payload=t.payload;
ALTER TABLE pg_temp.pilot_verified_links ADD PRIMARY KEY(id);
DELETE FROM cti.v2_mitre_local_read_dev;
INSERT INTO cti.v2_mitre_local_read_dev(version_id,payload_sha256)
 SELECT t.version_id, encode(sha256(convert_to(t.payload::text,'UTF8')),'hex')
 FROM pg_temp.pilot_target t JOIN cti.object_access_policies p ON p.version_id=t.version_id
 WHERE p.owner_organization_id=1 AND p.visibility='private' AND p.redistribution_allowed IS FALSE
 AND (p.embargo_until IS NULL OR p.embargo_until<=statement_timestamp())
 AND t.payload->'object_marking_refs' = '["marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"]'::jsonb
 AND (NOT(t.payload?'granular_markings') OR t.payload->'granular_markings'='[]'::jsonb)
 AND NOT EXISTS(SELECT 1 FROM cti.v2_object_restrictions r WHERE r.version_id=t.version_id AND r.enabled)
 AND NOT EXISTS(SELECT 1 FROM cti.stix_version_conflicts f WHERE f.existing_version_id=t.version_id AND f.status IN ('open','reviewing'))
 AND EXISTS(SELECT 1 FROM pg_temp.pilot_links l WHERE l.version_id=t.version_id)
 AND NOT EXISTS(SELECT 1 FROM pg_temp.pilot_links l LEFT JOIN pg_temp.pilot_verified_links k ON k.id=l.id WHERE l.version_id=t.version_id AND k.id IS NULL);
SELECT (SELECT count(*) FROM pg_temp.pilot_target) AS marked_versions,
 (SELECT count(*) FROM pg_temp.pilot_links) AS source_links,
 (SELECT count(*) FROM pg_temp.pilot_verified_links) AS verified_links,
 (SELECT count(*) FROM cti.v2_mitre_local_read_dev) AS eligible_versions;
DO $test$ BEGIN
 IF (SELECT count(*) FROM pg_temp.pilot_target) <> 31795 OR (SELECT count(*) FROM cti.v2_mitre_local_read_dev) <> 31795 THEN
   RAISE EXCEPTION 'P04 not all expected versions passed; inspect, do not loosen conditions';
 END IF;
END $test$;
\echo 'P04 PASS'
UPDATE cti.v2_mitre_review_gate_dev SET active=true,reviewed_at=statement_timestamp(),valid_until=statement_timestamp()+interval '24 hours',invalidated_at=NULL,invalidation_reason=NULL WHERE singleton;
\echo 'P06 viewer positive/negative RLS and listing tests'
SET SESSION AUTHORIZATION cti_api_demo_login;
SELECT session_user, current_user, cti.v2_actor_id() AS actor, row_security_active('cti.stix_object_versions'::regclass) AS rls_active;
SELECT count(*) AS visible_versions, count(*) FILTER (WHERE version_id IN (4,5,6)) AS restricted_visible FROM cti.stix_object_versions;
SELECT count(*) AS list_function_first_100 FROM cti.list_tenant_stix_versions(false,100);
DO $test$ BEGIN
 IF cti.v2_actor_id() IS DISTINCT FROM 1::bigint OR NOT row_security_active('cti.stix_object_versions'::regclass) OR has_table_privilege(current_user,'cti.v2_mitre_local_read_dev','SELECT') THEN RAISE EXCEPTION 'P06 identity/RLS/manifest ACL failed'; END IF;
 IF (SELECT count(*) FROM cti.stix_object_versions) <> 31796 OR EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id IN (4,5,6)) OR (SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)) <> 100 THEN RAISE EXCEPTION 'P06 visibility or listing mismatch'; END IF;
END $test$;
RESET SESSION AUTHORIZATION;
\echo 'P06 PASS'
DO $test$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_gate_dev WHERE singleton AND active AND valid_until>statement_timestamp()) OR NOT EXISTS(SELECT 1 FROM cti.v2_mitre_review_events_dev WHERE active AND db_session_user='postgres') THEN RAISE EXCEPTION 'G review state or event missing'; END IF;
 IF cti.v2_marking_allowed((SELECT min(version_id) FROM cti.v2_mitre_local_read_dev),1,1,false) IS DISTINCT FROM false OR cti.v2_marking_allowed((SELECT min(version_id) FROM cti.v2_mitre_local_read_dev),1,1,true) IS DISTINCT FROM false THEN RAISE EXCEPTION 'G general marking path changed'; END IF;
END $test$;
SELECT active,reviewed_at,valid_until FROM cti.v2_mitre_review_gate_dev;
COMMIT;
\echo 'G RENEW COMMIT COMPLETE - TEST DATABASE ONLY'
