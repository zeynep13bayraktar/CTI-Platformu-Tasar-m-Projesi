-- TEST ONLY: limited service audit role, no access to CTI data.
DO $guard$ BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='cti.v2_db_actor_bindings'::regclass AND attname='db_role_oid' AND NOT attisdropped) THEN
  RAISE EXCEPTION 'Isolated 29.11B required'; END IF;
END $guard$;
CREATE ROLE cti_v2_api_failure_writer NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA cti TO cti_v2_api_failure_writer;
GRANT USAGE ON SEQUENCE cti.audit_logs_id_seq TO cti_v2_api_failure_writer;
GRANT INSERT(actor_kind,action,target_type,event_status,request_id,metadata) ON cti.audit_logs TO cti_v2_api_failure_writer;
CREATE POLICY v2_api_failure_insert ON cti.audit_logs FOR INSERT TO cti_v2_api_failure_writer
WITH CHECK (actor_kind='service' AND actor_user_id IS NULL AND actor_ref IS NULL
 AND organization_id IS NULL AND target_id IS NULL AND target_type='api_request'
 AND action='api.request.rejected' AND request_id IS NOT NULL
 AND event_status IN ('denied','failure')
 AND metadata->>'reason' IN ('unauthenticated','expired','inactive','not_visible','invalid_request','permission_denied','db_error')
 AND jsonb_typeof(metadata->'subject_user_id') IN ('number','null')
 AND metadata=jsonb_build_object('reason',metadata->'reason','subject_user_id',metadata->'subject_user_id'));
