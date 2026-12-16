-- Candidate only: execute exclusively in guarded disposable rehearsal clone.
DO $guard$ BEGIN
 IF current_database() !~ '^cti14pm_[0-9a-f]{16}$' OR current_setting('port')<>'55433'
 OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
 OR current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'Wrong disposable environment'; END IF;
 IF EXISTS(SELECT 1 FROM cti.permissions WHERE code='pipeline.metadata.read') OR EXISTS(SELECT 1 FROM cti.roles WHERE name='CTI v2 Pipeline Reader') THEN RAISE EXCEPTION 'Candidate already present'; END IF;
END $guard$;
CREATE OR REPLACE FUNCTION cti.v2_privileged_expected(p_name text) RETURNS text[]
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'cti', 'pg_temp'
    AS $$
 SELECT CASE p_name
 WHEN 'CTI v2 Org Administrator' THEN ARRAY['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']
 WHEN 'CTI v2 Marking Manager' THEN ARRAY['marking.clearance.manage']
 WHEN 'CTI v2 IAM Manager' THEN ARRAY['tenant.role.assign.basic']
 WHEN 'CTI v2 Membership Manager' THEN ARRAY['tenant.membership.manage.basic']
 WHEN 'CTI v2 Group Manager' THEN ARRAY['tenant.group.manage.basic']
 WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage']
 WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read']
 WHEN 'CTI v2 Pipeline Reader' THEN ARRAY['pipeline.metadata.read'] END
$$;

INSERT INTO cti.permissions(code,description) VALUES ('pipeline.metadata.read','Governed aggregate operational metadata; requires source.document.read');
INSERT INTO cti.roles(name,description) VALUES ('CTI v2 Pipeline Reader','Governed read-only pipeline metadata');
INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name='CTI v2 Pipeline Reader' AND p.code='pipeline.metadata.read';
CREATE ROLE cti_pipeline_read_owner_app NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_pipeline_read_owner_app;
GRANT EXECUTE ON FUNCTION cti.v2_auth_self_access_app() TO cti_pipeline_read_owner_app;
GRANT SELECT (id,owner_organization_id) ON cti.data_sources TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.data_sources FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (id,source_id) ON cti.raw_documents TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.raw_documents FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (id,document_id,status,conflict_id) ON cti.stix_ingestion_items TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.stix_ingestion_items FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (id,document_id,existing_version_id,status) ON cti.stix_version_conflicts TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.stix_version_conflicts FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (version_id,owner_organization_id) ON cti.object_access_policies TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.object_access_policies FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (stage,event,item_id,document_id) ON cti.v2_ingest_service_events TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.v2_ingest_service_events FOR SELECT TO cti_pipeline_read_owner_app USING (true);
GRANT SELECT (item_id,stage,expires_at) ON cti.v2_ingest_work_leases TO cti_pipeline_read_owner_app;
CREATE POLICY pipeline_metadata_select_app ON cti.v2_ingest_work_leases FOR SELECT TO cti_pipeline_read_owner_app USING (true);
CREATE FUNCTION cti.pipeline_summary_app() RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog','cti','pg_temp'
SET row_security TO 'on'
AS $fn$
DECLARE a record; result jsonb;
BEGIN
 -- No caller-supplied user, organization, SQL or identifier.
 SELECT * INTO a FROM cti.v2_auth_self_access_app();
 IF NOT FOUND OR NOT COALESCE('source.document.read'=ANY(a.effective_permissions),false)
 OR NOT COALESCE('pipeline.metadata.read'=ANY(a.effective_permissions),false) THEN RETURN NULL; END IF;
 IF EXISTS (SELECT 1 FROM unnest(ARRAY['cti.data_sources','cti.raw_documents','cti.stix_ingestion_items','cti.stix_version_conflicts','cti.object_access_policies','cti.v2_ingest_service_events','cti.v2_ingest_work_leases']::regclass[]) x(rel) WHERE row_security_active(x.rel) IS DISTINCT FROM TRUE) THEN RAISE EXCEPTION 'Pipeline RLS required'; END IF;
 WITH docs AS MATERIALIZED (
  SELECT d.id FROM cti.raw_documents d JOIN cti.data_sources s ON s.id=d.source_id
  WHERE s.owner_organization_id=a.organization_id
 ), conflicts AS MATERIALIZED (
  SELECT c.id,c.document_id,c.status FROM cti.stix_version_conflicts c
  JOIN docs d ON d.id=c.document_id
  JOIN cti.object_access_policies p ON p.version_id=c.existing_version_id AND p.owner_organization_id=a.organization_id
 ), items AS MATERIALIZED (
  SELECT i.id,i.status FROM cti.stix_ingestion_items i JOIN docs d ON d.id=i.document_id
  WHERE i.status<>'conflict' OR EXISTS(SELECT 1 FROM conflicts c WHERE c.id=i.conflict_id AND c.document_id=i.document_id)
 ), events AS MATERIALIZED (
  SELECT e.stage,e.event FROM cti.v2_ingest_service_events e
  WHERE (e.document_id IS NOT NULL AND e.item_id IS NULL AND EXISTS(SELECT 1 FROM docs d WHERE d.id=e.document_id))
  OR (e.document_id IS NULL AND e.item_id IS NOT NULL AND EXISTS(SELECT 1 FROM items i WHERE i.id=e.item_id AND (e.event<>'conflict' OR i.status='conflict')))
 ), leases AS MATERIALIZED (
  SELECT l.stage,l.expires_at FROM cti.v2_ingest_work_leases l JOIN items i ON i.id=l.item_id
 )
 SELECT jsonb_build_object(
 'candidate_status',COALESCE((SELECT jsonb_object_agg(status,n) FROM (SELECT status,count(*) n FROM items GROUP BY status) x),'{}'::jsonb),
 'conflict_status',COALESCE((SELECT jsonb_object_agg(status,n) FROM (SELECT status,count(*) n FROM conflicts GROUP BY status) x),'{}'::jsonb),
 'service_events',COALESCE((SELECT jsonb_object_agg(stage||':'||event,n) FROM (SELECT stage,event,count(*) n FROM events GROUP BY stage,event) x),'{}'::jsonb),
 'leases',jsonb_build_object('active',(SELECT count(*) FROM leases WHERE expires_at>statement_timestamp()),'expired',(SELECT count(*) FROM leases WHERE expires_at<=statement_timestamp()))
 ) INTO result;
 RETURN result;
END $fn$;
ALTER FUNCTION cti.pipeline_summary_app() OWNER TO cti_pipeline_read_owner_app;
REVOKE ALL ON FUNCTION cti.pipeline_summary_app() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cti.pipeline_summary_app() TO cti_tenant_reader;
