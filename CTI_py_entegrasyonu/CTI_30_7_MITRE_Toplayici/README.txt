CTI 30.7 - MITRE TAXII local collector (no PostgreSQL writes)

PowerShell from CTI_py_entegrasyonu:
.\.venv\Scripts\python.exe .\CTI_30_7_MITRE_Toplayici\cti_30_7_collect.py

Default: up to 3 additional pages of 100 objects each, Enterprise ATT&CK collection
already used in 30.2. Uses existing stix2validator dependency. No database credentials.
Same command resumes a prior incomplete scan. --pages 10 requests up to 10 additional
pages. --status verifies and prints existing checkpoint without network. --self-test
runs synthetic storage checks without network or validator. --scan enterprise_refresh_01
starts a separate full scan; no incremental date watermark or cross-scan comparison yet.
A completed scan never silently restarts. Do not delete spool/ or edit SQLite files.
Do not share spool publicly; retained raw data and license evidence are for controlled use.
Keep 30.5 evidence and earlier 30.2 snapshots. No publication or redistribution permission.

Spool SQLite stores raw TAXII page bytes, SHA256, timestamps, selected HTTP headers,
canonical object contents, every occurrence, validation results, and opaque next token.
Page writes/checkpoint advance in one transaction. Exact canonical JSON duplicates are
retained as occurrences; distinct contents sharing STIX ID/version remain separately stored.
The version key matches our existing SQL modified fractional-zero normalization; an
unversioned object uses @unversioned. These are conflict candidates, not resolved conflicts.
No comparison with the 25 already imported PostgreSQL versions is performed here.
No claim that validator success means factual correctness or publication eligibility.
On 429/temporary network failures, retry is bounded; long Retry-After stops the run.
No redirects, no guesswork if more=true without next or token repeats. Server tokens
can expire; an error preserves committed pages, and a separate scan can be started later.
TAXII can support added_after fallback, but it is deliberately not automated here to
avoid accidental gaps at equal timestamps. A finished scan is not a point-in-time snapshot.
No automatic scheduler, PostgreSQL importer, ingestion service grants, or cross-scan
incremental reconciliation is included in this step. These are subsequent stages.

Checks performed in authoring environment: Python syntax, synthetic local SQLite tests
(resume, duplicates, conflicts, rollback, cursor errors, raw tampering), ZIP integrity.
Real MITRE network and installed STIX validator execution not tested here.
