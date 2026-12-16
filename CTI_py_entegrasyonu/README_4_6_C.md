# 4.6.C — Actor-bound access profile API (development only)

Prerequisite: successful 4.6.B SQL migration in cti_api_dev on 127.0.0.1:55432 and all 4.5 modules installed. Extract at backend project root; no existing source overwritten. No SQL/DPAPI changes.

- New GET /api/v1/auth/access returns user_id, organization_id, email, organization_name, assigned_roles, effective_permissions. No request-supplied identity. Primary organization only. Uses existing ActorQueries, read-only actor_connection, same SessionStore and no-store middleware. Existing /auth/me contract is unchanged. Empty roles/permissions are valid. Malformed SQL rows fail closed (503); missing/mismatched identity is 401 with token revocation. Role names describe assignments, not authorization decisions.
- Stop old API before starting new app. Keep only test PostgreSQL running. React remains stopped for this step.

```
python -m unittest discover -s api -p "test_*_dev.py" -v
python -m uvicorn api.auth_access_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log
```

In another activated venv terminal:
```
python -m api.verify_auth_access_actor_dev
```
Expected 159 unit tests for the accumulated development suite, 14 new tests. Existing local extra modules may change discovery count. Live verifier prompts for three application passwords (never send them in chat), compares exact known fixture profiles, checks token isolation and existing me/list contract. No fixed MITRE visible count requirement; 4.5.F remains the full STIX integration test. Cleanup is attempted in finally. Restart server before retry if rate limited.

Unit tests ran using fake database connections; real Windows DPAPI/PostgreSQL and HTTP not run in build environment. The unit test of changed permissions simulates a database response; real SQL rollback test was 4.6.B, not a committed live permission-change HTTP test. UI still unchanged. Fresh SQL snapshot per request does not guarantee immediate revocation of every in-flight result. Production readiness, group/temporary permission regression and frontend fail-closed behavior remain separate work.
