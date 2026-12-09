CTI 33.5 - NVD KEV enrichment (local staging only)
Run from the project root with the existing virtualenv:
.\.venv\Scripts\python.exe .\CTI_33_5_NVD_Entegrasyonu\cti_33_5_nvd.py
Requires the exact successful 33.1 CISA snapshot. No credentials, no PostgreSQL.
19 requests of up to 100 CVE IDs. A seven-second pause precedes each request.
On HTTP/network failure stop; retain completed checkpoints. Honor Retry-After before a later retry.
Missing IDs require review, not deletion. Complete batches are not a global NVD snapshot.
Raw API responses, hashes, URLs and metadata are stored in state/nvd_kev.sqlite3.
Structural checks only; no complete JSON schema or live network verification by author.
NVD data is not endorsed or certified by NVD. See https://nvd.nist.gov/developers/vulnerabilities
