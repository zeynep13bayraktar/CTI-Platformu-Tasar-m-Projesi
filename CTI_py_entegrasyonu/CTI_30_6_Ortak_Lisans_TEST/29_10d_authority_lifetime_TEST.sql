-- TEST ONLY: apply after 29.10C in verified disposable cluster.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regclass('cti.v2_privileged_baseline_quarantine') IS NULL THEN RAISE EXCEPTION 'Isolated 29.10C required'; END IF;
END $guard$;
-- Missing validity is deliberately non-authorizing. Existing rows are not silently grandfathered.
ALTER TABLE cti.v2_privileged_authorities ADD COLUMN valid_from timestamptz,
 ADD COLUMN valid_until timestamptz,
 ADD CONSTRAINT v2_authority_finite_window CHECK (
  (valid_from IS NULL AND valid_until IS NULL) OR
  (valid_from IS NOT NULL AND valid_until IS NOT NULL AND isfinite(valid_from) AND isfinite(valid_until)
   AND valid_until > valid_from AND valid_until <= valid_from + interval '90 days'));
-- Old pending requests cannot survive the new authority model.
UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=clock_timestamp(),end_reason='authority lifetime migration'
 WHERE status='pending';
-- Existing trigger invalidates pending requests when authority rows are changed.
-- Approved role grants remain independent of the approver's later authority expiry.
CREATE OR REPLACE FUNCTION cti.v2_privileged_actor_allowed(p_actor bigint,p_org bigint,p_action text)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,cti,pg_temp AS $fn$
 SELECT cti.v2_has_membership(p_actor,p_org) AND EXISTS(
 SELECT 1 FROM cti.v2_privileged_authorities a
 WHERE a.user_id=p_actor AND a.organization_id=p_org
 AND a.valid_from<=clock_timestamp() AND a.valid_until>clock_timestamp()
 AND CASE p_action WHEN 'request' THEN a.can_request WHEN 'approve' THEN a.can_approve WHEN 'revoke' THEN a.can_revoke ELSE false END)
$fn$;
-- No new table grants or callable provisioning API. Bootstrap requires real identity and independent custodians.
