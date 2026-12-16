# 4.5.B — Token / actor connection bridge (DEV only)

New files only: `api/actor_http_dev.py`, `api/test_actor_http_dev.py`, `api/verify_actor_http_dev.py`, this README. Extract into the project root. Requires the installed 4.4.G and 4.5.A packages, and existing 4.4.C identities. No SQL migrations or vault changes.

Stop older HTTP apps and keep the test PostgreSQL instance on 127.0.0.1:55432. Run only:

```powershell
python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev api.test_auth_http_hardened_dev api.test_actor_db_dev api.test_actor_http_dev -v
python -m uvicorn api.actor_http_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log
```
In a second project terminal with the venv active:

```powershell
python -m api.verify_actor_http_dev
```

Expected: 102 tests; B00–B06 live verification; demo and analyst each 31796 visible, foreign 0. If count drops to 1, verify the existing MITRE review gate; don't bypass it. Review valid until 2026-12-15 17:38:36 +03 (unless invalidated earlier). Restart the test app before repeating a failed login test (local rate limits and sessions reset). Do not start the old demo STIX app or frontend yet. No new STIX list/detail/search routes. The diagnostic path is `/api/v1/dev/actor-check`; returns caller's actor ID, org, RLS boolean, and visible count only. Remove diagnostic route before production.

Architecture: reuse the hardened factory with an explicit shared SessionStore. Only a valid bearer session selects a Principal. ActorQueries runs a fixed trusted operation using actor_connection, waits for its final identity check and connection close, then resolves token again. No client role or SQL selection; no fallback. Invalid identity revokes the used token and returns 401; backend failures produce sanitized 503. No-store middleware is inherited. A revoked or expired token detected after a query discards the result; this does not guarantee instant cancellation of already running queries or eliminate a race after final validation. No pooling, no streaming. Count may be expensive, so this is a loopback diagnostic only. No central session store, distributed limiting, or production transport configuration. Real test DB, DPAPI and HTTP must be validated on Windows; unit tests use test doubles.
