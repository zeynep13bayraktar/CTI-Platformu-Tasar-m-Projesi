-- TEMPORARY invoker procedure for the disposable DBA test connection ONLY.
-- External evidence UUIDs are placeholders; not proof of actual independent approvals.
CREATE FUNCTION pg_temp.cti_root_transition_test(p_org bigint,p_action text,p_requesters bigint[],p_approvers bigint[],p_until timestamptz,p_evidence_a uuid,p_evidence_b uuid,p_reason text,p_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,cti,pg_temp AS $fn$
DECLARE t timestamptz; healthy boolean; initialized boolean; roster bigint[]; u bigint; before_json jsonb; after_json jsonb;
BEGIN
 IF current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'
 OR current_user<>session_user OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper)
 THEN RAISE EXCEPTION 'Isolated DBA only' USING ERRCODE='42501'; END IF;
 PERFORM cti.v2_lifecycle_maintenance_gate(); t:=clock_timestamp();
 roster:=p_requesters||p_approvers;
 IF p_action IS NULL OR p_action NOT IN ('bootstrap','rotate','recover') OR p_id IS NULL OR p_evidence_a IS NULL OR p_evidence_b IS NULL OR p_evidence_a=p_evidence_b
 OR p_requesters IS NULL OR p_approvers IS NULL OR cardinality(p_requesters)<>2 OR cardinality(p_approvers)<>2
 OR array_ndims(p_requesters)<>1 OR array_ndims(p_approvers)<>1
 OR (SELECT count(DISTINCT x) FROM unnest(roster) x)<>4
 OR p_until IS NULL OR NOT isfinite(p_until) OR p_until<=t OR p_until>t+interval '90 days'
 OR nullif(btrim(p_reason),'') IS NULL OR length(p_reason)>4000
 OR NOT EXISTS(SELECT 1 FROM cti.organizations WHERE id=p_org AND is_active)
 OR EXISTS(SELECT 1 FROM cti.v2_root_transition_events WHERE id=p_id OR evidence_a IN (p_evidence_a,p_evidence_b) OR evidence_b IN (p_evidence_a,p_evidence_b))
 THEN RAISE EXCEPTION 'Root transition denied' USING ERRCODE='42501'; END IF;
 FOREACH u IN ARRAY roster LOOP
  IF cti.v2_has_membership(u,p_org) IS DISTINCT FROM TRUE OR NOT EXISTS(SELECT 1 FROM cti.v2_db_actor_bindings b WHERE b.user_id=u AND b.enabled)
  THEN RAISE EXCEPTION 'Root candidate inactive/unbound' USING ERRCODE='42501'; END IF;
 END LOOP;
 -- Healthy quorum: at least one live, bound requester and one live, bound approver.
 SELECT count(DISTINCT s.duty)=2 INTO healthy FROM cti.v2_authority_custodians s
 WHERE s.organization_id=p_org AND s.valid_from<=t AND s.valid_until>t
 AND cti.v2_has_membership(s.user_id,p_org)
 AND EXISTS(SELECT 1 FROM cti.v2_db_actor_bindings b WHERE b.user_id=s.user_id AND b.enabled);
 SELECT EXISTS(SELECT 1 FROM cti.v2_root_transition_events WHERE organization_id=p_org) INTO initialized;
 IF (p_action='bootstrap' AND (initialized OR EXISTS(SELECT 1 FROM cti.v2_authority_custodians WHERE organization_id=p_org)))
 OR (p_action='rotate' AND (NOT initialized OR NOT healthy))
 OR (p_action='recover' AND (NOT initialized OR healthy))
 THEN RAISE EXCEPTION 'Root state incompatible with requested transition' USING ERRCODE='42501'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.user_id),'[]'::jsonb) INTO before_json FROM cti.v2_authority_custodians s WHERE s.organization_id=p_org;
 UPDATE cti.v2_authority_proposals SET status='invalidated',ended_at=t,end_reason='offline root transition' WHERE organization_id=p_org AND status='pending';
 IF p_action='recover' THEN
  -- Conservative loss-of-quorum recovery: remove downstream management authority and invalidate privileged grants.
  -- Basic roles and other tenants are not modified. Existing data-release decisions need separate incident review.
  DELETE FROM cti.v2_privileged_authorities WHERE organization_id=p_org;
  UPDATE cti.v2_privileged_requests SET status='invalidated',ended_at=t,end_reason='offline quorum recovery' WHERE organization_id=p_org AND status IN ('pending','approved');
  DELETE FROM cti.v2_org_user_roles WHERE organization_id=p_org AND v2_privileged_request_id IS NOT NULL;
 END IF;
 DELETE FROM cti.v2_authority_custodians WHERE organization_id=p_org;
 INSERT INTO cti.v2_authority_custodians(user_id,organization_id,duty,valid_from,valid_until)
 SELECT x,p_org,'request',t,p_until FROM unnest(p_requesters) x
 UNION ALL SELECT x,p_org,'approve',t,p_until FROM unnest(p_approvers) x;
 SELECT jsonb_agg(to_jsonb(s) ORDER BY s.user_id) INTO after_json FROM cti.v2_authority_custodians s WHERE s.organization_id=p_org;
 INSERT INTO cti.v2_root_transition_events(id,organization_id,action,occurred_at,operator_db_role,roster,prior_roster,evidence_a,evidence_b,reason,valid_until)
 VALUES(p_id,p_org,p_action,t,session_user,after_json,before_json,p_evidence_a,p_evidence_b,p_reason,p_until);
 INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata)
 VALUES(p_org,'service','iam.root.'||p_action,'root_transition',p_id::text,'success',p_id,jsonb_build_object('operator_db_role',session_user,'reason',p_reason,'evidence_a',p_evidence_a,'evidence_b',p_evidence_b,'prior_roster',before_json,'roster',after_json));
END $fn$;
REVOKE ALL ON FUNCTION pg_temp.cti_root_transition_test(bigint,text,bigint[],bigint[],timestamptz,uuid,uuid,text,uuid) FROM PUBLIC;
