# T165 — Local main runtime lifecycle and bounded concurrent reads

## Scope
T164 acceptance has passed. This package is the first executable part of stage 15, not final product or production acceptance. It performs real HTTP over loopback using the already accepted T164 launcher, with the current-user DPAPI vault and actual Analyst identity. No new account, SQL migration, HBA edit, MITRE approval, database server shutdown or worker execution. No new external dependencies. Existing stage 14 source files and private acceptance records must be retained.

## Run
1. Extract the two Python files and this README into the existing backend root (where `cti14_main_runtime.py` is located). Stop Uvicorn, Vite, browser, collector/validator/importer and other clients/writers. Keep main PostgreSQL 5432 running, preserve the test cluster 55432, and keep rehearsal 55433 stopped. Do not enable live collection for this test.
2. In backend PowerShell with the existing `.venv` active:

```powershell
python -m unittest -q test_cti15_runtime_e2e
python .\cti15_runtime_e2e.py
```

Expected unittest: `Ran 15 tests`, `OK`. Type `PROVE-E2E-RUNTIME-15` when prompted. Enter the main postgres password (used only for read-only before/after checks); after the program has verified the local API, enter the previously created application password (not the database password). Do not share either. Do not launch Uvicorn or Vite manually while this program is running. No passwords in command-line arguments or child environment, no password/token/email in receipts.

## Checks
- T165A verifies T164 receipt and TCP receipt against accepted T163 enrollment, exact main DB identity/snapshot, HBA and inactive MITRE. Requires ports 8003 and 5173 free.
- First owned child starts the unchanged T164 `--serve` launcher. OpenAPI title/version/17 paths checked before any login. T165B verifies one intentionally invalid password (401), two successful independent sessions, fourth attempt for same account within the 60-second rolling window (429); only four bounded attempts, no guessing or stress test. T165C verifies three parallel reads on two tokens; logout of A invalidates A and preserves B. This is same-user session isolation, not a cross-organization concurrency proof.
- T165D abruptly terminates only the owned Uvicorn child and observes closed TCP port; main PostgreSQL stays running. A second owned child is started using the same launcher; T165E verifies old B token rejected on four protected routes, fresh login, same actor/permissions and visibility, empty MITRE, logout. This tests process-local session behavior on actual restart, not DB outage, durable sessions, automatic service restart or browser outage recovery. No graceful-shutdown claim.
- T165F after children stop, main database snapshot / actor / HBA / inactive policy rechecked read-only, both listener ports closed. Only after all success, writes a private `stage15_runtime_e2e_accepted.json` receipt in existing T159 folder; no token or password. No receipt on failed test. Final line:

```
STAGE 15 LOCAL RUNTIME LIFECYCLE VERIFIED - PIPELINE AND FINAL SYSTEM ACCEPTANCE PENDING
```

If anything fails, send redacted status only. No automatic rerun of previous steps or deletion of records; do not start worker or edit HBA. Child output is suppressed to avoid exposing sensitive data; if startup failure, inspect the existing `--serve` manually with no login only after confirming both ports free. The test cleans up only its own child process; it never kills an unrelated listener. Local trusted maintenance environment assumed, not an adversarial local-host proof. Final snapshot equality covers the previously tracked state, not all physical/statistical server state.

## Remaining
Stage 15 still needs an isolated ingestion/lifecycle proof against current migrated schema, MITRE invalidation/concurrency checks appropriate to that proof, explicit remaining scope review and final handoff. Real MITRE use approval, license notice compliance, continuous scheduler, live TAXII export, TLS/public deployment, multi-user operations and production resilience are not accepted by this test. Existing T164 browser evidence is operator-reported, not automated; T165 does not rerun it. Prior stage 13 JS suite/build is unchanged; T165 does not modify frontend. The actual worker source in `CTI_33_0_Aktarim_Koprusu/cti_worker_live.py` targets 5432 by default, so do not run it for this proof. No external collection during this test.

Local preparation: 15 pure Python unit tests with mocked HTTP and owned process boundaries, plus syntax check. Windows child handling, real TCP/login and PostgreSQL read-only verification require the operator run.
