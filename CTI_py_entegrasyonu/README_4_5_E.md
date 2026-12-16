# 4.5.E — Actor-bound STIX search (DEV)

Extract into the existing CTI_py_entegrasyonu root. Requires the installed 4.4.B/D/E/F/G and 4.5.A/B/C/D packages. Adds files only; no database, DPAPI or frontend changes. Keep the legacy 8001 and authentication-only 8002 servers stopped. Stop the previous 8003 app before starting this one. Keep the isolated test PostgreSQL at 127.0.0.1:55432 running.

```powershell
python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev api.test_auth_http_hardened_dev api.test_actor_db_dev api.test_actor_http_dev api.test_stix_list_actor_dev api.test_stix_detail_actor_dev api.test_stix_search_actor_dev -v
python -m uvicorn api.stix_search_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log
```

In a separate activated terminal run `python -m api.verify_stix_search_actor_dev`. Enter existing APPLICATION passwords locally. Do not send secrets. Expected 143 unit tests and E00–E06 live checks. The live verification assumes the existing fixed dataset, a valid MITRE review (31,796/31,796/0), and an ASCII named object among the newest 100; if not, stop and share the failure label. Do not repeatedly retry logins (rate limiting). If MITRE approval has expired, stop the API and use the previously validated `02_renew_dev.sql` on test DB only before restarting.

Search contract matches original stix_dev.py: q length <=200, object_type length <=100 (exact case-sensitive type filter), limit 1–100 default 50, literal case-insensitive substring search over STIX ID and payload name, newest ingestion first with version ID tie-break, count is returned rows, not total. Blank filters are allowed; no wildcard expansion, full text search, pagination or schema changes. Uses parameterized SQL and the established ActorQueries/actor_connection path, shared session store, existing RLS, post-query identity/session checks and no-store middleware. Results are materialized before connection closes. No elevated database lookup or fallback to demo role. Foreign user's empty search returns 200. Search is version-based, not deduplicated by STIX ID.

143 tests executed successfully in a local Python environment using the previous packages and mock DB connections. Live PostgreSQL/Windows DPAPI/HTTP verification must be run on the user's machine; query cost at full dataset and exact behavior under concurrent revocation are not certified. Existing development probe, RAM session store, single worker, plaintext loopback HTTP, rate limiting and production limitations remain. Phase 4.5.F will perform combined API/connection isolation tests; do not switch the frontend to the new server yet.
