-- Disposable DBA-only procedure; evidence UUIDs are synthetic, not signed approvals.
CREATE FUNCTION pg_temp.cti_operator_transition_test(p_role text,p_action text,p_until timestamptz,p_evidence_a uuid,p_evidence_b uuid,p_reason text,p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE t timestamptz; r oid;
BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432' OR current_user<>session_user OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper) THEN RAISE EXCEPTION 'Isolated DBA only' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate(); t:=clock_timestamp();
 SELECT oid INTO r FROM pg_roles WHERE rolname=p_role;
 IF r IS NULL OR p_id IS NULL OR p_evidence_a IS NULL OR p_evidence_b IS NULL OR p_evidence_a=p_evidence_b OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000 OR p_action IS NULL OR p_action NOT IN ('issue','revoke')
 OR EXISTS(SELECT 1 FROM cti.v2_operator_authorizations WHERE evidence_a IN (p_evidence_a,p_evidence_b) OR evidence_b IN (p_evidence_a,p_evidence_b) OR revoke_evidence IN (p_evidence_a,p_evidence_b) OR revoke_evidence_b IN (p_evidence_a,p_evidence_b)) THEN RAISE EXCEPTION 'Operator transition denied' USING ERRCODE='42501'; END IF;
 IF p_action='issue' THEN
  IF NOT cti.v2_operator_role_eligible(r) OR p_until IS NULL OR NOT isfinite(p_until) OR p_until<=t OR p_until>t+interval '24 hours' OR EXISTS(SELECT 1 FROM cti.v2_operator_authorizations WHERE role_oid=r AND revoked_at IS NULL) THEN RAISE EXCEPTION 'Operator issue denied' USING ERRCODE='42501'; END IF;
  INSERT INTO cti.v2_operator_authorizations(id,db_role,role_oid,valid_from,valid_until,issued_by,evidence_a,evidence_b,reason) VALUES(p_id,p_role,r,t,p_until,session_user,p_evidence_a,p_evidence_b,p_reason);
 ELSE
  UPDATE cti.v2_operator_authorizations SET revoked_at=t,revoked_by=session_user,revoke_evidence=p_evidence_a,revoke_evidence_b=p_evidence_b,revoke_reason=p_reason WHERE id=p_id AND role_oid=r AND revoked_at IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'Operator revocation denied' USING ERRCODE='42501'; END IF;
 END IF;
END $fn$;
REVOKE ALL ON FUNCTION pg_temp.cti_operator_transition_test(text,text,timestamptz,uuid,uuid,text,uuid) FROM PUBLIC;
