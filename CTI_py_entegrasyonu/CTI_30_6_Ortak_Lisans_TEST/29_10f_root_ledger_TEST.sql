-- Isolated test candidate. No online root provisioning function is installed.
DO $guard$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432'
 OR to_regclass('cti.v2_authority_custodians') IS NULL THEN RAISE EXCEPTION 'Isolated 29.10E required'; END IF;
END $guard$;
CREATE TABLE cti.v2_root_transition_events (
 id uuid PRIMARY KEY, organization_id bigint NOT NULL REFERENCES cti.organizations(id),
 action text NOT NULL CHECK(action IN ('bootstrap','rotate','recover')),
 occurred_at timestamptz NOT NULL, operator_db_role name NOT NULL,
 roster jsonb NOT NULL, prior_roster jsonb NOT NULL,
 evidence_a uuid NOT NULL, evidence_b uuid NOT NULL CHECK(evidence_a<>evidence_b),
 reason text NOT NULL CHECK(length(btrim(reason)) BETWEEN 1 AND 4000),
 valid_until timestamptz NOT NULL CHECK(valid_until>occurred_at AND valid_until<=occurred_at+interval '90 days'),
 UNIQUE(evidence_a),UNIQUE(evidence_b)
);
CREATE INDEX v2_root_transition_scope ON cti.v2_root_transition_events(organization_id,occurred_at);
ALTER TABLE cti.v2_root_transition_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_root_transition_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_root_transition_events FROM PUBLIC,cti_tenant_reader,cti_v2_lifecycle_operator;
