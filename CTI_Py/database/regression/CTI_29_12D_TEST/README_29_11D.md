29.11D - local HTTP request boundary / failure audit test only
Run from project directory: .\.venv\Scripts\python.exe .\CTI_29_11D_TEST\cti_v2_29_11d_test.py
Source 5432 read-only; test cluster 55432; HTTP binds loopback ephemeral port. No external service, no human identity verification.
One fresh connection and READ COMMITTED transaction per request. Fixed synthetic endpoints, no arbitrary SQL. Rejected actions written separately by a limited audit service, with service attribution and server-derived synthetic subject metadata. No passwords, tokens, payloads or exception strings in failure logs. Audit outages return 503 on rejected requests.
Not production: IdP, vault, TLS, full endpoint/TAXII implementation, monitoring, restore/OID reconciliation and final regression remain open. No source database changes.
