# 4.5.A — Actor-bound read-only PostgreSQL connections (DEV)

Add `api/actor_db_dev.py` and `api/test_actor_db_dev.py` to the existing project. No old files are replaced. Requires the 4.4.B/D/E/G modules and installed `cti.v2_auth_self_profile_dev()` function. Use the existing Windows venv, DPAPI vault and test PostgreSQL on 127.0.0.1:55432/cti_api_dev. Stop FastAPI and React for this isolated test. No database or credential writes.

`python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev api.test_auth_http_hardened_dev api.test_actor_db_dev -v`

`python -m api.actor_db_dev`

Enter the three APPLICATION passwords locally. The test verifies actual actor/OID/current profile, loopback endpoint, read-only READ COMMITTED mode, role restrictions and active RLS using fresh TCP connections; no SET ROLE, privileged fallback or shared pool. It also verifies direct table counts, existing list function, a common sample's detail access, and denied versions 4/5/6. Expected counts for the current unchanged fixture are 31796/31796/0 (Demo/Analyst/Foreign). If baseline is 1, check the MITRE review validity as administrator; if expired or revoked as part of the known test lifecycle, use the previously reviewed renewal procedure only after confirming why it was invalidated. Do not bypass review or change RLS to pass this test.

`actor_connection()` is an internal trusted context manager accepting only a server-authenticated Principal. It validates the stored credential against it, checks the actual connection identity and current self profile before and after the trusted operation. Fetch results inside the context and only return after successful exit. No untrusted SQL or user-controlled role names. The second identity check is not a full transactional guarantee of instantaneous permission/marking revocation; in-flight SQL uses its own snapshot. Future HTTP integration must recheck session validity and use only parameterized queries with RLS, handle not-found responses outside the context, and preserve the current auth response contract. No STIX HTTP route is enabled by this package. No pooling, concurrency benchmark, or production deployment yet.

Unit tests use simulated DB connections. Live Windows/DPAPI/PostgreSQL tests run on the user's machine. Never send application passwords, DB passwords, token values, DPAPI files, or dumps containing secrets in chat.
