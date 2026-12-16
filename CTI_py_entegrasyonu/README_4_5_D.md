# 4.5.D — Actor-bound STIX details (DEV)

Additive files only; requires 4.4.B–G and 4.5.A–C. No schema or vault writes. The legacy API is not imported or modified. The existing list and authentication routes remain. Search is absent. Stop the old 8003 application and start:

```powershell
python -m uvicorn api.stix_detail_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log
```

In another terminal, run `python -m api.verify_stix_detail_actor_dev`. Prompts for application passwords, not database passwords. Uses the existing nonredirecting loopback client. No payload or secret logging. Restart server before repeating tests due to the in-memory login limiter. If the visible baseline changes, check the MITRE review and use the previously reviewed renewal script if appropriate. Keep other API instances, frontend and ingestion services stopped for this test.

GET /api/v1/stix/versions/{version_id} accepts a positive signed bigint. Uses parameterized SELECT on cti.stix_object_versions via existing actor_connection and ActorQueries, respecting RLS; no separate elevated query to check existence. Response fields match legacy: version_id, stix_id, object_type, ingested_at, payload. Validates payload id/type and metadata before returning, and materializes the result before connection closure and token recheck. An absent or RLS-hidden row returns the same 404 body; this does not guarantee timing indistinguishability. Invalid path yields 422, invalid session 401, DB or result errors sanitized 503. No-store inherited. No request-supplied actor, no streaming, no connection pooling. Existing in-flight revocation and response race limitations remain. Full payload is governed by current version-level RLS and marking policy, not by new field-level redaction. Live verifier expects current fixture baseline (31796/31796/0; restricted IDs 4,5,6 and max bigint assumed absent); it checks status codes, while unit tests also check identical 404 response body. The live PostgreSQL/DPAPI checks are not run in the packaging environment.

Cumulative unit tests:

```powershell
python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev api.test_auth_http_hardened_dev api.test_actor_db_dev api.test_actor_http_dev api.test_stix_list_actor_dev api.test_stix_detail_actor_dev -v
```
