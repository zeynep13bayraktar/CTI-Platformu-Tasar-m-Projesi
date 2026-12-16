-- Only temporary tables in disposable clone; no marking rule or gate is installed.
DO $guard$ BEGIN
 IF current_database() !~ '^cti14mr_[0-9a-f]{16}$' OR current_setting('port')<>'55433' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong disposable environment'; END IF;
 IF EXISTS (SELECT 1 FROM cti.marking_share_rules WHERE marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168') THEN RAISE EXCEPTION 'Unexpected existing marking rule; review separately'; END IF;
END $guard$;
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
CREATE TEMP TABLE pilot_target ON COMMIT DROP AS
 SELECT v.version_id, v.payload FROM cti.stix_object_versions v
 WHERE v.payload->'object_marking_refs' ? 'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168';
ALTER TABLE pg_temp.pilot_target ADD PRIMARY KEY(version_id);
CREATE TEMP TABLE pilot_links ON COMMIT DROP AS
 SELECT os.id,os.version_id,os.document_id,os.extraction_method
 FROM cti.object_sources os JOIN pg_temp.pilot_target t ON t.version_id=os.version_id;
CREATE INDEX ON pg_temp.pilot_links(version_id);
CREATE INDEX ON pg_temp.pilot_links(document_id);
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
CREATE TEMP TABLE pilot_verified_links ON COMMIT DROP AS
 SELECT DISTINCT l.id FROM pg_temp.pilot_links l
 JOIN pg_temp.pilot_target t ON t.version_id=l.version_id
 JOIN cti.stix_ingestion_items i ON i.document_id=l.document_id AND i.imported_version_id=l.version_id
 JOIN pg_temp.pilot_raw_items a ON a.document_id=i.document_id AND a.item_index=i.item_index
 WHERE l.extraction_method='validated_stix_import' AND i.status IN ('imported','duplicate')
 AND i.validated_at IS NOT NULL AND i.candidate_payload=t.payload AND a.payload=t.payload;
ALTER TABLE pg_temp.pilot_verified_links ADD PRIMARY KEY(id);
CREATE TEMP TABLE pilot_eligible ON COMMIT DROP AS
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
ALTER TABLE pg_temp.pilot_eligible ADD PRIMARY KEY(version_id);
