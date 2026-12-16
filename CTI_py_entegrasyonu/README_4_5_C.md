# 4.5.C — Actor-bound STIX version list (DEV)

Additive files; requires installed 4.4.B–G and 4.5.A–B packages. No schema changes, no credential writes, no changes to legacy API or frontend. Keep PostgreSQL test instance 127.0.0.1:55432 running. Stop previous 8003 app. Run the new app on the same loopback port:

```powershell
python -m uvicorn api.stix_list_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log
```

In another terminal:

```powershell
python -m api.verify_stix_list_actor_dev
```

The verifier uses the loopback-only nonredirecting HTTP client from 4.5.B, prompts for application passwords, and revokes test sessions in finally. Do not disclose credentials. Restart the app before repeating the verifier because login limits persist in RAM. If visible baseline is 1 instead of 31796, inspect MITRE review status and renew only if appropriate using the existing reviewed renewal script.

Contract: GET /api/v1/stix/versions, limit default 50 (1–100), oldest_first default false. Returns count (returned rows, not total), limit, oldest_first, items [{version_id,stix_id,ingested_at}]. Uses existing cti.list_tenant_stix_versions(boolean,integer), explicit outer deterministic ordering by ingested_at and version_id. The list contains metadata, not STIX payloads. Detail and search remain absent. Authorization follows existing ActorQueries and actor_connection guards; no client role selection. Unknown query params cannot change actor. No-store inherited from hardened app. Results are fully materialized and checked before connection closes and token is rechecked. This is not an instantaneous revocation guarantee for in-flight queries or the final response race. No pagination beyond the old limit contract. No production exposure or pooling. Unit tests use mock connections; live PostgreSQL verification must be performed on the user's machine.

Run cumulative unit tests:

```powershell
python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev api.test_auth_http_hardened_dev api.test_actor_db_dev api.test_actor_http_dev api.test_stix_list_actor_dev -v
```
