DO $guard$
BEGIN
 IF current_database()<>'cti_platformu_vt' THEN
   RAISE EXCEPTION 'Sadece ana veritabani cti_platformu_vt'; END IF;
END
$guard$;
SELECT current_database() AS database_name,
 current_setting('server_version') AS postgresql_version,
 (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='cti' AND c.relkind IN ('r','p')) AS cti_tables,
 (SELECT count(*) FROM information_schema.columns
  WHERE table_schema='cti' AND table_name IN
    (SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
     WHERE n.nspname='cti' AND c.relkind IN ('r','p'))) AS cti_columns,
 (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='cti' AND c.relkind='v') AS cti_views,
 (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='cti') AS cti_functions,
 (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
  JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='cti' AND NOT t.tgisinternal) AS cti_triggers,
 (SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
  JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='cti') AS cti_indexes,
 (SELECT count(*) FROM pg_policies WHERE schemaname='cti') AS cti_rls_policies,
 (SELECT count(*) FROM cti.stix_object_versions) AS stix_versions,
 (SELECT count(*) FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p
    ON p.version_id=v.version_id WHERE p.version_id IS NULL) AS unowned_legacy_versions,
 (SELECT count(*) FROM cti.retention_policies WHERE enabled) AS active_retention_rules,
 (SELECT count(*) FROM cti.db_tenant_identities WHERE enabled) AS live_tenant_mappings;