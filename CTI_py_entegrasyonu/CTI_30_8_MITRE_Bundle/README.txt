CTI 30.8 - MITRE ATT&CK v20.1 bundle evidence and comparison
Extract as a sibling of CTI_30_7_MITRE_Toplayici in CTI_py_entegrasyonu.
Stop other collectors before running.
PowerShell:
.\.venv\Scripts\python.exe .\CTI_30_8_MITRE_Bundle\cti_30_8_bundle.py
No PostgreSQL connection. Existing TAXII SQLite spool opened mode=ro, query_only, read transaction.
Uses existing stix2-validator installed in venv. Do not change security settings.
Files: three official release bundles and LICENSE.txt at a single GitHub commit, saved with SHA256 and response metadata. No license approval. The commit response is from the official GitHub API. Hashes provide local integrity, not independent signature verification.
Network retries limited; on 403/429 or Retry-After stop and respect server instructions. No credentials needed. Does not query TAXII.
Rerun same command after ordinary interruption: completed downloads and fresh bundle validation results are cached by content hash and validator version. Old TAXII results retained as historical evidence; not revalidated here. If validator environment changes beyond package version, use a fresh validation cache before relying on results. If process forcibly terminated, running.lock may remain; check no process is running before removing that lock only. Do not delete the spool.
Reports in evidence/attack-20.1: download_manifest.json, comparison.csv, bundle_occurrences.csv, version_conflict_candidates.csv, summary.json, run_status.json. Use reports only when run_status.json indicates completion of current run. Comparison is by canonical JSON SHA256, STIX ID and normalized modified timestamp. Same version with different content is a candidate, not proof of semantic conflict; no automatic overwrite. Other version does not mean newer. TAXII-only records retained; absence from a release is not proof of deletion. Validation does not prove source truth or permission to publish.
Send terminal SUMMARY and DONE. No database changes or publication.
Self-test: add --self-test. Synthetic comparison, cache and tamper detection only; real endpoint and real validator require user environment.

Correction: case-insensitive license recognition; verify plain-text content type and recognizable notice/terms, preserve exact bytes, keep review pending. Extract over original folder to retain existing pinned commit evidence.
