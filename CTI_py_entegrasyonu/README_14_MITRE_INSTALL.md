# T157 — MITRE inactive policy installation, retained rehearsal only

T156 A–F and 12 unit tests passed on user's Windows PostgreSQL 18.7. T156 clone `cti14mr_888c5836b0ef87df` removed, temporary roles rolled back, source checked state unchanged. No real approval was issued. This package installs the same proven SQL with only the database-name guard changed in memory after SHA-256 validation; the original two SQL files remain unchanged. Port 55433, retained rehearsal `80c8d1a405b4d64f`, DB `cti_platformu_vt`. Never apply to 5432 or 55432. No new restore.

## Run
Copy five files into backend root; keep all earlier T14 files, including `cti14_mitre_policy_proof.py`, `cti14_pipeline_install.py`, restore, ACL, relation, foundation and actor proof modules. Keep main and dev PostgreSQL running, other clients/services closed, rehearsal stopped. `.venv` active.

```powershell
python -m unittest -q test_cti14_mitre_install
python .\cti14_mitre_install.py
```

Expected 11 tests OK. Confirmation `INSTALL-MITRE-INACTIVE-14`; main postgres password (read only), second rehearsal postgres password. Do not send passwords, marker JSON, dumps. Do not run SQL separately. Script opens and stops retained rehearsal itself. No real gate activation, no user creation, no new global role or change to existing role assignments.

## Assertions
T157A: accepted T156 marker plus original 56-table snapshot; compare main and rehearsal. T157B: transaction guard, exact baseline recheck, re-run the proven evidence SQL (4,5,0,31795,32097,32097,31795), validate marking index, install inactive candidate. Verify manifest equals temporary eligible set, 3 new FORCE RLS tables, 2 new security-definer trigger functions, 4 new policies, 12 invalidation triggers and one event trigger (ALWAYS), narrow ACL, unbound tenant cannot directly access new tables, exactly one initial inactive event. Compare all existing data fingerprints, sequences, roles/memberships, old catalog rows and ACL representation; only the exact tested branch of v2_can_read_version is permitted to change. T157C: commit only on rehearsal. T157D: read-only post-commit snapshot and inactive state recheck; T157E: stop rehearsal, compare checked main state. Marker `mitre_install_rehearsal.json` saved privately only after success. New counts: 59 tables, 102 functions, 304 policies, 61 triggers, 10 app roles, 20 permissions; no real user. Three new manifest/review/event tables, not the dev gate. Existing unknown-marking access remains denied. These counts refer to the known T155 baseline and the intended additions, not a live result until execution.

Success: `STAGE 14 MITRE INACTIVE APP REHEARSED - MAIN UNCHANGED; NO READ APPROVAL`

No concurrency or actual license approval claim. The approved-corpus policy has been tested using synthetic activation only, not a real approval lifecycle. Global conservative invalidation may close the gate on unrelated data writes. In-flight reads, continuous ingestion, approval/renewal authorization, license notices in actual UI and copies, external TAXII export remain open. No direct activation SQL supplied. Next: identity/HTTP integration rehearsal and explicit policy decision before any real MITRE activation. An inactive policy can allow baseline ordinary data only (not 31,795 marked versions). Production migration must not blindly copy local test settings or credentials. If any failure, do not retry or delete anything; send complete redacted output, note whether T157C appeared. No claim of actual PostgreSQL execution here; local 11 Python tests and syntax/ZIP verification only.
