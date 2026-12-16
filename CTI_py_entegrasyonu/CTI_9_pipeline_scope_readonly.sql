\set ON_ERROR_STOP on
\pset pager off
\echo 'STAGE 9 - PIPELINE SCOPE AUDIT (ADMIN DIAGNOSTIC ONLY)'
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL statement_timeout = '30s';
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog, cti, pg_temp;
SET LOCAL row_security = on;
DO $guard$
BEGIN
 IF current_database() <> 'cti_api_dev' OR current_setting('port') <> '55432'
 OR session_user <> 'postgres' OR current_user <> 'postgres'
 OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 OR current_setting('transaction_read_only') <> 'on' THEN
  RAISE EXCEPTION 'Wrong test environment';
 END IF;
END $guard$;
\echo 'Q90 - Actual permission catalog and role permission sets'
SELECT code FROM cti.permissions ORDER BY code COLLATE "C";
SELECT r.name AS role_name, r.v2_custom_org,
 COALESCE(array_agg(p.code ORDER BY p.code COLLATE "C") FILTER (WHERE p.code IS NOT NULL), ARRAY[]::text[]) AS codes
FROM cti.roles r LEFT JOIN cti.role_permissions rp ON rp.role_id=r.id
LEFT JOIN cti.permissions p ON p.id=rp.permission_id
GROUP BY r.id,r.name,r.v2_custom_org ORDER BY r.name,r.id;
\echo 'Q91 - Candidate status and source ownership'
SELECT s.owner_organization_id, i.status, count(*) AS items
FROM cti.stix_ingestion_items i
LEFT JOIN cti.raw_documents d ON d.id=i.document_id
LEFT JOIN cti.data_sources s ON s.id=d.source_id
GROUP BY s.owner_organization_id,i.status ORDER BY s.owner_organization_id NULLS LAST,i.status;
\echo 'Q92 - Conflict status and safe lineage classification (no IDs or contents)'
WITH mapped AS (
 SELECT c.status,s.owner_organization_id AS source_org,
 CASE WHEN s.owner_organization_id IS NULL THEN 'unattributed_source'
 WHEN p.owner_organization_id IS NULL THEN 'existing_version_policy_missing'
 WHEN p.owner_organization_id <> s.owner_organization_id THEN 'different_organization'
 ELSE 'same_organization' END AS lineage
 FROM cti.stix_version_conflicts c
 LEFT JOIN cti.raw_documents d ON d.id=c.document_id
 LEFT JOIN cti.data_sources s ON s.id=d.source_id
 LEFT JOIN cti.object_access_policies p ON p.version_id=c.existing_version_id
)
SELECT source_org,status,lineage,count(*) AS conflicts FROM mapped
GROUP BY source_org,status,lineage ORDER BY source_org NULLS LAST,status,lineage;
\echo 'Q93 - Service events by source owner, stage and event type'
WITH mapped AS (
 SELECT e.stage,e.event,s.owner_organization_id,
 CASE WHEN s.owner_organization_id IS NULL THEN 'unattributed' ELSE 'attributed' END AS lineage
 FROM cti.v2_ingest_service_events e
 LEFT JOIN cti.stix_ingestion_items i ON e.document_id IS NULL AND e.item_id=i.id
 LEFT JOIN cti.raw_documents d ON d.id=CASE
 WHEN e.document_id IS NOT NULL AND e.item_id IS NULL THEN e.document_id
 WHEN e.document_id IS NULL AND e.item_id IS NOT NULL THEN i.document_id
 ELSE NULL END
 LEFT JOIN cti.data_sources s ON s.id=d.source_id
)
SELECT owner_organization_id,stage,event,lineage,count(*) AS events FROM mapped
GROUP BY owner_organization_id,stage,event,lineage ORDER BY owner_organization_id NULLS LAST,stage,event,lineage;
\echo 'Q94 - Lease counts only (no tokens)'
SELECT s.owner_organization_id,l.stage,count(*) AS leases,
 count(*) FILTER (WHERE l.expires_at>statement_timestamp()) AS active,
 count(*) FILTER (WHERE l.expires_at<=statement_timestamp()) AS expired
FROM cti.v2_ingest_work_leases l
LEFT JOIN cti.stix_ingestion_items i ON i.id=l.item_id
LEFT JOIN cti.raw_documents d ON d.id=i.document_id
LEFT JOIN cti.data_sources s ON s.id=d.source_id
GROUP BY s.owner_organization_id,l.stage ORDER BY s.owner_organization_id NULLS LAST,l.stage;
\echo 'Q95 - Direct pipeline SELECT must remain unavailable to existing application roles'
SELECT a.role_name,c.relname AS table_name,
 has_table_privilege(a.role_name::name,c.oid,'SELECT') AS table_select,
 has_any_column_privilege(a.role_name::name,c.oid,'SELECT') AS any_column_select,
 c.relrowsecurity AS rls_enabled,c.relforcerowsecurity AS rls_forced
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN (VALUES ('cti_api_demo_login'),('cti_api_analyst_dev'),('cti_api_foreign_dev')) a(role_name)
WHERE n.nspname='cti' AND c.relname IN ('stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases')
ORDER BY a.role_name,c.relname;
\echo 'Q96 - Current MITRE review gate (no renewal)'
SELECT active,valid_until,active AND valid_until>statement_timestamp() AS currently_valid
FROM cti.v2_mitre_review_gate_dev WHERE singleton;
ROLLBACK;
\echo 'STAGE 9 PIPELINE SCOPE AUDIT COMPLETE - READ ONLY; NOT ACCEPTANCE'
