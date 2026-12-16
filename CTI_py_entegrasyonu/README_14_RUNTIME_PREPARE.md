# T161 — Main runtime / first account preparation (read only)

T160 real main SQL migration is accepted. Do not rerun T160. This package does not create users or roles, grant permissions, edit HBA, start an API, or open the MITRE gate. Keep other main-cluster clients stopped; 5432/55432 running, 55433 stopped. Preserve all earlier files and private acceptance records.

Copy the three Python files and this README to the backend root. Keep `cti_app_rehearsal` and `api` exactly as used in the successful T158 proof, and previous T14 Python files. In the active `.venv`:

```powershell
python -m unittest -q test_cti14_runtime_prepare
python .\cti14_runtime_prepare.py
```

10 unit tests expected. Confirmation `PREPARE-RUNTIME-14`. Only main postgres password, read-only. Do not share it. T161A checks T160 accepted identity, exact 59-table state and ACL digest, no users/bindings, inactive MITRE and baseline roles. T161B checks libpq >=16, `require_auth` parameter parsing, random sample DPAPI memory roundtrip and 17 route contracts. No persistent vault yet. T161C prints *planning inventory*, not a PASS/authorization proof: HBA rule numbers, type, selector categories, authentication method, coarse address class, count of other connectable databases for the tenant reader. No raw HBA lines, addresses, options, filenames or passwords are printed. Selectors, especially regex/hostnames, are approximate; the view describes current file contents, not necessarily the loaded/first matched rule. Counts do not prove effective remote access or its denial. No HBA changes. T161D compares the two observed main snapshots and HBA inventory. Only a private local planning marker `main_runtime_prepare.json` is written in the existing T159 directory, without passwords. It contains a randomly planned login role name. Preserve it. No runtime listener or account login is started.

Expected final line: `STAGE 14 MAIN RUNTIME PREPARED - NO ACCOUNT OR HBA CHANGE; ENROLLMENT PENDING`

The candidate runtime explicitly injects a credentials loader (none provided by default), fixed 127.0.0.1:5432/cti_platformu_vt, accepted DB OID, per-actor DB login/role OID and read-only RLS identity checks. It enforces libpq `require_auth=scram-sha-256` on actor connections (actual main actor handshake still pending). Reuses the accepted T158 route factory, drops `/api/v1/dev/actor-check`; no new externally listening ASGI singleton or dev vault fallback. The candidate alone is not deployment-ready. Future persistent vault must bind records to main DB identity and use current-user DPAPI, enroll first actual user with explicitly chosen email/basic role/password (no elevated role, no automatic MITRE approval), check effective HBA/authentication and cluster-wide connection scope, then verify real TCP FastAPI and React. Do not copy proof identities. No fake user, no HBA grant based solely on inventory. No production deployment, TLS/reverse proxy, multi-worker sessions, account recovery or concurrent MITRE ingestion acceptance in this package. If error, preserve files and send redacted output; do not rerun T160.

Local Linux tests: 10/10 unit/mock tests and actual FastAPI route introspection. No psycopg driver installed here; live PostgreSQL, Windows DPAPI, driver support and HBA inventory await user's run. PostgreSQL libpq require_auth: https://www.postgresql.org/docs/18/libpq-connect.html
