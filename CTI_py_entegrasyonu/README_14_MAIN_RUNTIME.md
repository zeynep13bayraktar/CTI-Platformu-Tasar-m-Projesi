# T164 — Local main API / TCP / React acceptance

T163 enrollment, SCRAM, five other DB explicit rejects and persistent DPAPI ASGI proof passed in the user's Windows environment. Do not rerun T163, T160 or HBA setup. Copy both Python files and README to backend root. Keep the accepted T158 package `cti_app_rehearsal`, T161 candidate, T163 vault code and previous T14 files. No SQL mutation, new role, MITRE approval, HBA edit or credential copy in T164. Never share private records, vault, email, tokens or passwords. 5432/55432 stay up; 55433 stopped, collectors and other clients stopped. This is a local single-process demo/acceptance, not public/production deployment. Existing frontend source remains unchanged (legacy 'Test API' text may still be displayed, and synthetic demo is separate; do not choose demo).

Backend terminal A (existing active .venv):

```powershell
python -m unittest -q test_cti14_main_runtime
python .\cti14_main_runtime.py --serve
```

12 tests expected. T164A verifies the T163 accepted/precommit record chain and HBA bytes, reloads the current-user DPAPI vault, authenticates the actual actor with SCRAM, checks identity and one visible STIX version, validates 17 routes and starts Uvicorn bound to 127.0.0.1:8003, one worker, no reload, no access log, forwarded headers disabled. No admin password is required by server. Wait for Uvicorn startup and actual listener message. Never start `api.monitoring_dev` simultaneously. If bind or startup fails, stop. Keep terminal A open.

Frontend terminal B in existing `cti-frontend` folder (not backend root). Preserve the accepted stage 13 files; Vite `vite.config.js` proxy `/api/v1/` must target `http://127.0.0.1:8003`, with `changeOrigin: true` as in the inspected source. If local config differs, stop and report, don't send password to wrong service. Start:

```powershell
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Do not use `--host 0.0.0.0` or old API. Keep terminal B open. In a third backend terminal C with active .venv:

```powershell
python .\cti14_main_runtime.py --tcp-check
```

T164B verifies direct OpenAPI title/version/path set and 401 bearer challenges through Vite. Only after that, type your application password (not postgres). Actual login is direct to main API; verify same token via both direct and proxy identity/access; exercise all real Analyst GET contracts, exact one version 26705, list/search, detail/graph, dashboard, MITRE empty, sources, empty TAXII, four privileged routes 403 and protected hidden versions 404. Verify health only reports API/DB and leaves the four other components not_checked. T164C. Logout through proxy and verify all protected GETs via proxy and direct /auth/me reject same token, T164D. Private receipt only, no password/token/email. If fail, do not browser login or repeat blindly; send redacted status. Expected: `STAGE 14 TCP API AND PROXY VERIFIED - MANUAL UI ACCEPTANCE PENDING`.

Only now open http://127.0.0.1:5173 and log in using your actual app account (not PostgreSQL admin, not dev fixture, not demo). Manually verify these six grouped checks:
1. Login and profile show own actual email and organization, effective permissions = stix.object.read, source.document.read, taxii.collection.read; Analyst.
2. Dashboard and STIX object list show one accessible version (not 31,799). Open its detail.
3. Global search for the visible STIX ID / sources; no synthetic records in authenticated live results. TAXII catalogue empty.
4. MITRE matrices empty; no access to privileged IAM, Audit, Pipeline validation/conflicts or sharing management. The collection page may show scoped source metadata. Menu is not a security boundary.
5. System Health shows API and DB, other components not checked.
6. Logout returns to login. Do not choose demo. Legacy test wording is not proof of dev DB use; actual TCP token/identity proof above establishes connection. If UI behaves unexpectedly, do not accept; report which check failed without credentials or raw objects.

After six checks pass, close browser and Ctrl+C both Vite and API. In terminal C:

```powershell
python .\cti14_main_runtime.py --verify
```

Type `ACCEPT-LOCAL-UI-14` only if all six grouped UI checks really passed. Enter main postgres password locally, read-only. Checks both loopback listener ports closed, T164 TCP marker, accepted main identity / HBA, existing account, inactive MITRE, exact 59-table T163 snapshot / extra ACL; writes private `main_local_runtime_accepted.json`. T164E is operator-reported UI, not automated browser evidence. T164F is real database recheck. Expected `STAGE 14 LOCAL MAIN RUNTIME ACCEPTED - STAGE 15 E2E PENDING`. No further migration, enrollment or HBA modification. On failure preserve records and report status; do not delete receipt or rerun enrollment. Stage 15 end-to-end final acceptance still pending, including service lifecycle, recovery, concurrency, public deployment/TLS not claimed. MITRE active approval not granted; license notices, real approval and concurrent ingestion acceptance remain open. Local tests: 12 Python unittest incl actual FastAPI route introspection and trusted-host ASGI test, HTTP mocked; no live Windows/Postgres/Vite or browser run here. No local JS changes/tests required for this package.
