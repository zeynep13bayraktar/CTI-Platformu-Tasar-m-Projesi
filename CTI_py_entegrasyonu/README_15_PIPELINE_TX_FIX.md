# T166 transaction-context correction

## Reason
The first real run reached T166A, then `Unbound tenant or direct ACL exposed` from the unchanged T157 `check_inactive()` helper. T166 had opened its administrator connection with autocommit=True, then called a helper that uses SET LOCAL SESSION AUTHORIZATION. Outside an explicit transaction SET LOCAL cannot persist into the following query; the test could measure postgres privileges instead of the unbound reader. This is a test-context defect, not evidence of a permission leak; actual corrected PostgreSQL execution is still necessary.

Actual first-run evidence: 15 Python tests OK, clone cti15ing_f08a008c17d3c632 created; T166E owned clone/roles removed; T166F main snapshot, HBA and inactive gate unchanged and rehearsal stopped. No T166B/C/D or successful acceptance receipt. The old retained-rehearsal final comparison was skipped on the exception. The next run checks the full accepted baseline before doing anything new.

## Operator instructions
Extract these three files to the existing backend root. Replace only `cti15_pipeline_e2e.py` and `test_cti15_pipeline_e2e.py`; retain the existing `cti15_worker_core.py` and all other T14/T15 files and private receipts. No SQL/HBA changes, restore or account enrollment. Keep main 5432 and dev 55432 in their previous state, rehearsal 55433 stopped, Uvicorn/Vite/browser/other clients/writers stopped. Never run the original live worker CLI. Run:

```powershell
python -m unittest -q test_cti15_pipeline_e2e
python .\cti15_pipeline_e2e.py
```

Expected 22 tests, OK. Confirm `PROVE-PIPELINE-E2E-15`; enter main postgres password (read only) and second rehearsal postgres password locally. No new dependency or credential changes. No need to start any service manually. The program creates a new owned disposable clone, verifies its marker/OID and removes only that clone and tagged roles. It checks existing accepted snapshots before proceeding; prior residue stops it. On failure send redacted output only and stop.

## Changed checks
- Before seeding, the unchanged `check_inactive()` executes in one explicit read-only transaction on the guarded disposable DB. Verify session_user/current_user are both cti_tenant_reader and actor_id is NULL, then restore postgres; run all existing checks and verify restored admin identity inside and outside the transaction. New T166A1 PASS.
- After real SCRAM Viewer login, check no direct table or column privileges on all three MITRE tables; actual SELECT must fail with SQLSTATE 42501. No RLS, ACL or SQL definitions changed.
- T166E2 checks retained full rehearsal snapshot/catalog/extra ACL after successful cleanup, even if the proof raised an exception. Cleanup failure stops the proof, and no acceptance receipt is written. Main is checked in the existing finally block.
- Remaining worker chain and bounded two-session COMMIT invalidation scenario unchanged. Actual STIX validator, RPCs and strict expected counts remain required.

Success line remains:
```
STAGE 15 ISOLATED PIPELINE AND COMMIT INVALIDATION VERIFIED - FINAL ACCEPTANCE PENDING
```

Local verification: 22 pure Python tests (15 existing + 7 regressions), syntax compilation; no live PG/Windows/STIX runtime in authoring environment. Unit tests simulate transaction boundaries and ACL results; not database proof. Existing scope limitations remain, including no live TAXII, no production worker scheduler or real MITRE approval. Do not mark T166 accepted until the operator success line is observed.
