CTI 33.4 - CISA CVE model installation and verified snapshot

Extract into CTI_py_entegrasyonu alongside CTI_33_1, 33_2 and 33_3 folders.
Close pgAdmin and avoid other database activity. Leave existing scheduled
staging task unchanged (it does not connect to PostgreSQL).
Run from project root:
  .\.venv\Scripts\python.exe .\CTI_33_4_CISA_Kurulumu\cti_33_4_kurulum.py

Requires the original CISA snapshot, 33.2 plan, and exact successful 33.3 report.
Only the target database/port guard is adapted from tested DDL.
The program takes a full local database backup and checks its archive list/hash,
not a new restore test. Keep that backup private; it contains actual data.
Approve only with ELS 33.4 KUR. Schema and imports commit in one transaction.
Sequence counters can advance even on a rollback. If an error occurs, do not
rerun blindly; send final status and STOP details (not passwords or raw data).
Success: local_33_4_cisa_snapshot_verified
No new STIX objects, role changes, source activation, publication or automation.
New CVE tables remain admin-only. Existing original raw_documents security
model is unchanged. Production tenant access is not tested or enabled here.
