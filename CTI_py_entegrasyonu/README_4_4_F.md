# 4.4.F — Isolated HTTP authentication pilot

Additive files only. Do not replace `auth_dev.py`, `stix_dev.py`, or any earlier module. Do not run the legacy server or frontend during this test. Start from the project root with the existing venv and test PostgreSQL on 127.0.0.1:55432.

1. For TestClient tests, `python -m pip show httpx`; if missing, `python -m pip install httpx==0.28.1` (the version used in the build environment).
2. `python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev api.test_auth_http_dev -v`
3. Start the separate one-worker server: `python -m uvicorn api.auth_http_dev:app --host 127.0.0.1 --port 8002 --workers 1 --no-access-log`
4. In another venv terminal: `python -m api.verify_auth_http_dev`. Enter application passwords only. On a failed smoke test, stop and send the non-secret output; restart the server before retrying to clear test sessions/rate limits. Stop server with Ctrl+C when done.

Security scope: no data routes registered; no STIX/legacy app import or mount. Only development loopback, no frontend routing change. Login validates credentials and DB actor; /me reloads local record, checks identity fields against the session, and rechecks the real PostgreSQL actor and role OID. Email and organization metadata still originate in the DPAPI record; there is no live SQL profile lookup or membership-policy check in this app. DB/vault failures deny access with generic 503; explicit local record mismatch rejects and revokes the token. A transient DB failure does not itself permanently revoke a session. Logout needs only a valid token, works during DB failure. Fixed global 5 attempts/60s retained, per-user/IP and body-size hardening deferred to 4.4.G. Invalid request fields sanitized. Process-local sessions are not suitable for multiple workers. Actual credential store and PostgreSQL unchanged. No production deployment or TLS claim. Never point frontend or old data routes to this app until 4.5 is complete.

Tests: 56 unittest cases passed in build environment, HTTP tests with FastAPI TestClient (mock verifier and actor checks); actual HTTP smoke test requires Windows DPAPI and local PostgreSQL and is not run in build environment. Unit-test environment FastAPI 0.128.2, httpx 0.28.1, Pydantic 2.13.5; user versions may differ.
