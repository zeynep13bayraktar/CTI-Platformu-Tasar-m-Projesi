# 4.4.E — Development session store

Additive package: extract into CTI_py_entegrasyonu. Requires the installed 4.4.B and 4.4.D modules and provisioned 4.4.C fixtures. No existing files are replaced. No SQL or DPAPI writes. Keep the test PostgreSQL (55432) running; FastAPI/React and collectors stopped.

Run:

```powershell
python -m unittest api.test_auth_users_dev api.test_auth_verify_dev api.test_auth_sessions_dev -v
python -m api.auth_sessions_dev
```

The first command runs 42 tests (11 storage, 14 password verification, 17 sessions). It uses fake storage encryption, mocked actor checks, a simulated monotonic clock, and real Python threads. The second uses the three real application passwords and existing DPAPI/DB actor checks; no raw tokens or passwords are printed. Expected E01 (three users), E02 identity separation, E03 single-session logout, E04 internal user-wide revocation, E05 fresh-store rejection, and completion.

Design: 256-bit opaque random bearer token; SHA-256 digest as dictionary key; immutable Principal and monotonic expiry only in the session record; fixed 1800-second TTL, no sliding refresh; 128 global and 8 per-user active sessions; reject at capacity, no automatic eviction of valid sessions; thread lock around mutation/lookup; expired records pruned on operations. Raw token returned only on issuance, not in repr. A bearer token can be used by anyone who possesses it. Never log tokens or include them in URLs. SessionStore.issue accepts trusted internal Principal objects, not request bodies. The injected test clock/token factory is not user controlled.

Scope: isolated development module only. It does not alter existing HTTP endpoints, add real HTTP sessions, recheck identity on each resolve, cancel already running requests, or implement shared persistent storage. Restart clears process-local sessions; multiple workers would have distinct stores. Revocation targets currently issued tokens, not future authentication. Before enabling multiuser HTTP: implement current identity/actor checks on requests, bind DB connections to the session's verified identity, enforce request rate limits, ensure token response cache controls, and verify all protected routes. Production centralized session/credential management remains open.
