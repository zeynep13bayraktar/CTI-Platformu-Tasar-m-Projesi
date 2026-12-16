# T166 — Isolated ingestion and MITRE commit invalidation

## Operator run
Extract all four files into the existing `CTI_py_entegrasyonu` root. Preserve existing stage 14 and 15 files. Existing original worker expected at `CTI_33_0_Aktarim_Koprusu/cti_worker_live.py` (the source reviewed from the backend ZIP); if absent or changed, stop and report. Existing stix2-validator 3.3.2 required; no automatic dependency installation. Keep main 5432 and test 55432 in their previous state, rehearsal 55433 stopped, API/UI/browser/other writers stopped. No real collection, no external TAXII fetch, no changes to actual worker CLI or vault. Never invoke `cti_worker_live.py` for this proof.

```powershell
python -m unittest -q test_cti15_pipeline_e2e
python .\cti15_pipeline_e2e.py
```

Expected `Ran 15 tests`, `OK`. Type `PROVE-PIPELINE-E2E-15`, then MAIN postgres password (read only) and SECOND rehearsal postgres password locally. Do not share passwords, role verifiers, tokens, payloads or private receipts.

## Proof scope
- T166A: verify exact T165 receipt and main T163/T164 state, original worker hash and unchanged worker core; use retained 55433 T157/T158 accepted 59-table state, not a copy of real account or main vault. New randomly named `cti15ing_...` DB with PUBLIC connect revoked, marker and OID. Only this DB is writable by the proof; no restore required. Four short-lived SCRAM logins with generated passwords, three separate service groups and one Viewer, no admin grants. All role/session/DB/port/OID checks before service work. The rehearsal cluster is isolated and only loopback; no claim that these disposable logins are HBA-restricted to one rehearsal database.
- T166B: existing queues/leases empty; exact stage RPC privilege matrix, direct raw-document SELECT denied for workers, initially disabled source denies collection. Original worker `run()`/`validate()` copied without main CLI/connection defaults; verify exact original source and copy. Uses real connections within proof process, not separate production worker processes. Strict local STIX validation is actually run (no mocks in proof), select a suitable existing manifest-marked single-version SDO that passes, fresh synthetic marked identity, invalid empty object. If no suitable fixture or validator warning on synthetic object, stop rather than relaxing strict policy.
- T166C: enable source 1 **only in clone**; synthetic gate active only in clone. Actual Collector RPC called with replay page in a transaction. A separate Viewer connection sees previous committed gate while writer uncommitted; following statement after commit sees gate closed and RLS hides sample. Check invalidation reason/event and exact replay (same raw hash, doc/run IDs). This is a bounded two-session READ COMMITTED interleaving; no guarantee of aborting already-running queries, no generalized race/deadlock proof. No actual approval. Fixture page includes synthetic and previously stored data, not a real new TAXII response. No license/redistribution approval implied.
- T166D: validator two valid, one rejected; importer one exact duplicate, one fresh imported; page finalizes partial (3/3 processed); 31,800 versions only in disposable clone, private ownership and no redistribution, exact source links, no outstanding leases, stage-attributed service events, gate remains closed, Viewer only sees original visible marking-definition. Disable source again and verify collection denied.
- T166E: only marker/OID-matched owned clone dropped, then marked temporary roles dropped; retained T157 full snapshot and extra ACL compared before/after. T166F: stop only own rehearsal server and recheck main state/HBA/inactive gate via existing T165 checks. Write private receipt `stage15_pipeline_e2e_accepted.json` under T159 folder only on success. Final line:

```
STAGE 15 ISOLATED PIPELINE AND COMMIT INVALIDATION VERIFIED - FINAL ACCEPTANCE PENDING
```

On failure stop; no blind retry, do not remove real or retained DB, do not rerun T160/T163 or edit HBA. Send redacted status only. Cleanup may fail, so preserve existing logs/markers; inspect before retry.

## Local verification and limitations
15 pure Python tests passed (mock RPC, guard, receipts, hashing, outcome checks); syntax compilation and ZIP CRC. No psycopg, real PostgreSQL, Windows DPAPI or STIX validator runtime available in authoring environment for this test. Actual Windows/PG/STIX proof pending. This does not verify production live TAXII retrieval, worker CLI processes/scheduling, production credentials, network failure, lease expiry/reclaim under current schema, broad concurrency stress, cross-tenant behavior beyond prior accepted tests, real approval or production deployment. Final scope review after result.
