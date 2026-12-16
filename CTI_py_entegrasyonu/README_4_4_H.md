# 4.4.H — live lifecycle regression (development only)

No existing files replaced. Back up cti_api_dev first, keep collectors, other APIs and React stopped. Start a fresh `api.auth_http_hardened_dev:app` on loopback port 8002, single worker, no access logging. Run `python -m api.verify_auth_lifecycle_dev` in a second terminal. Enter the test postgres password and existing Analyst and Demo application passwords; never share them. Run only once on a fresh server (3 admitted Analyst logins, 1 Demo login before restart). When prompted restart the same server in its terminal then press Enter in the test terminal. No secrets printed. H02 commits a temporary disable of the specific fixture; H04 restores the exact original enabled, non-expiring membership. The test checks for related authority custodian/proposal/privileged request records before disabling, because existing triggers may invalidate these. Do not run while other administrators or workers are changing IAM. No schema changes; no STIX endpoints.

If interrupted or connection fails, do not rerun blindly. Check the state as postgres in test DB: `SELECT user_id, organization_id, enabled, expires_at FROM cti.v2_org_memberships WHERE user_id=900000000441;`. If it is disabled by this test, and only after confirming no other intentional change, use the recovery SQL below. Never enable an unrelated or intentionally disabled account. A power loss or process kill can prevent finally cleanup, or commit outcome can be uncertain. A pre-test backup is recommended. The script does not bypass any existing triggers.

```sql
BEGIN;
DO $g$ BEGIN
 IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR session_user<>'postgres' OR current_user<>'postgres' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN RAISE EXCEPTION 'Wrong environment'; END IF;
 IF NOT EXISTS(SELECT 1 FROM cti.users WHERE id=900000000441 AND organization_id=1 AND email='analyst@example.invalid' AND auth_subject='cti-4.4-dev-analyst' AND is_active AND NOT v2_offboarded) THEN RAISE EXCEPTION 'Wrong fixture'; END IF;
END $g$;
UPDATE cti.v2_org_memberships SET enabled=true WHERE user_id=900000000441 AND organization_id=1 AND enabled=false AND expires_at IS NULL RETURNING user_id, organization_id, enabled;
COMMIT;
```

Tests cover a confirmed membership mismatch (401 and token removal), unaffected Demo session, blocked login even with correct password, restoration without resurrecting the old token, fresh login, external restart and logout. If DB errors cause 503 rather than 401, test fails. This is not a comprehensive concurrent IAM regression or production authentication review. Existing 78 unit tests remain unchanged. No actual Windows/PG execution in authoring environment.
