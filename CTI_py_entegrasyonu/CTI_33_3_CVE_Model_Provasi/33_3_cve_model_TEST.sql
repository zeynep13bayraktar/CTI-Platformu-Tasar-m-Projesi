-- Candidate for isolated PostgreSQL 18 only. No live migration.
DO $$ BEGIN
 IF current_database() <> 'cti_platformu_v2_test_20261202_230037' OR current_setting('port') <> '55432' OR current_user <> 'postgres' THEN
  RAISE EXCEPTION 'Isolated target required';
 END IF;
END $$;
CREATE TABLE cti.v2_cve_source_snapshots (
 document_id bigint PRIMARY KEY REFERENCES cti.raw_documents(id) ON DELETE RESTRICT,
 provider text NOT NULL CHECK (provider IN ('cisa_kev','nvd')),
 source_revision text NOT NULL CHECK (btrim(source_revision) <> ''),
 catalog_version text,
 released_at timestamptz,
 record_count integer NOT NULL CHECK (record_count >= 0),
 catalog_sha256 text NOT NULL CHECK (catalog_sha256 ~ '^[0-9a-f]{64}$'),
 schema_bytes bytea,
 schema_sha256 text,
 license_bytes bytea,
 license_sha256 text,
 evidence_manifest jsonb NOT NULL CHECK (jsonb_typeof(evidence_manifest) = 'object'),
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(provider,source_revision),
 CHECK ((schema_bytes IS NULL AND schema_sha256 IS NULL) OR (schema_bytes IS NOT NULL AND schema_sha256 IS NOT NULL AND schema_sha256 = encode(sha256(schema_bytes),'hex'))),
 CHECK ((license_bytes IS NULL AND license_sha256 IS NULL) OR (license_bytes IS NOT NULL AND license_sha256 IS NOT NULL AND license_sha256 = encode(sha256(license_bytes),'hex'))),
 CHECK (provider <> 'cisa_kev' OR (source_revision ~ '^[0-9a-f]{40}$' AND catalog_version IS NOT NULL AND released_at IS NOT NULL AND schema_bytes IS NOT NULL AND license_bytes IS NOT NULL AND record_count > 0))
);
CREATE TABLE cti.v2_cve_source_observations (
 document_id bigint NOT NULL REFERENCES cti.v2_cve_source_snapshots(document_id) ON DELETE RESTRICT,
 cve_id text NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
 record_sha256 text NOT NULL CHECK (record_sha256 ~ '^[0-9a-f]{64}$'),
 payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
 PRIMARY KEY(document_id,cve_id)
);
CREATE INDEX v2_cve_source_observations_cve_idx ON cti.v2_cve_source_observations(cve_id);
ALTER TABLE cti.v2_cve_source_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_cve_source_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_cve_source_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cti.v2_cve_source_observations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON cti.v2_cve_source_snapshots,cti.v2_cve_source_observations FROM PUBLIC;
-- No tenant or service grants/policies in this stage. Admin-only staging.
