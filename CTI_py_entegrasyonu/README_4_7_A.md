# 4.7.A - Bidirectional private STIX isolation (development only)

Run only on the existing isolated cti_api_dev cluster (127.0.0.1:55432), with postgres and psql -X -v ON_ERROR_STOP=1. Stop React, all API processes and ingestion/other DB writers first. Keep PostgreSQL running. Do not run against cti_platformu_vt. No passwords should be shared.

The script guards database, port, loopback server address, expected actor bindings and organization IDs. It uses two reserved explicit version IDs and two synthetic STIX identity objects, with no marking or provenance. It inserts private policies, not production records. The normal MITRE invalidation trigger remains enabled; the gate is temporarily inactive inside the transaction. The script sets SESSION AUTHORIZATION to each of the three existing test logins, checks the actual actor/profile, RLS, direct version/object reads, list function, name search and latest-version view. Each actor must see its own synthetic object and not the other. This does not test the ingestion pipeline or HTTP concurrency. Synthetic entries never need to be visible to other connections.

The transaction ends with ROLLBACK, never COMMIT. Explicit identity IDs avoid advancing the object-version identity sequence. A separate read-only transaction checks baseline counts, absence of fixtures, review gate row fingerprint and review event count. An expired gate stays expired; this script does not renew it. An error stops psql, and disconnect rolls back the uncommitted transaction. Do not run pieces manually or rerun after an error without checking the output. The expected output ends with:

    A04 PASS - fixtures removed; baseline counts and MITRE gate/event state restored
    4.7.A BIDIRECTIONAL PRIVATE STIX ISOLATION VERIFIED - ROLLBACK ONLY

This is a SQL-layer test, not a full API test or production security certification. The SQL was compared with the supplied schema and installed migration source, not executed against the live PostgreSQL database here. If it fails, share the error output (not credentials). A backup of the development database is recommended before running any write-transaction test, even one designed to roll back.
