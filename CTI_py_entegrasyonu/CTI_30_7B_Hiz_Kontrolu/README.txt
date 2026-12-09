CTI 30.7B - Persistent MITRE rate control, same existing spool
Extract folder next to CTI_30_7_MITRE_Toplayici under CTI_py_entegrasyonu.
Do not delete or move the old collector or its spool. Do not run the old collector concurrently or again for network requests. This wrapper verifies its exact source SHA256 and reuses its page parsing, verification, STIX validation and transactional storage methods. It never calls the old fetch routine.

PowerShell from CTI_py_entegrasyonu:
.\.venv\Scripts\python.exe .\CTI_30_7B_Hiz_Kontrolu\cti_30_7b_collect.py --pages 100

Up to 100 additional pages, stopping early if complete. Same enterprise_initial.sqlite3; verifies all previously saved pages first. --status prints a verified summary without network. --pages 10 is also supported. This continuation tool refuses to create a new scan. No PostgreSQL credentials or writes. Ctrl+C preserves committed pages and persistent cooldown. An interrupted page is retried from its saved cursor.

At least 15 seconds after each completed request before the next; all retries pass through the same gate. 429 saves a minimum 615-second cooldown or longer Retry-After (numeric seconds or HTTP date), maximum 3 attempts per page. Delays >900 seconds stop safely; a later run honors the saved deadline. 400/403 etc are not retried. No guessed pagination token, no redirect, no IP rotation. Existing pages are preserved; expired tokens still require separate reconciliation. Local limiter is shared by patched scans in this installation via mitre_rate_state.sqlite3 and mitre_rate.lock. Keep these files, do not reset the clock or run old/other collectors against MITRE simultaneously. Does not enforce limits across other processes, computers or a shared public IP. Prior 30.7 requests were not recorded in the new limiter; start after the earlier cooldown has elapsed. MITRE policy: https://github.com/mitre-attack/attack-workbench-taxii-server/blob/main/docs/USAGE.md

Offline tests: .\.venv\Scripts\python.exe .\CTI_30_7B_Hiz_Kontrolu\self_test.py
Authoring checks: synthetic fake-clock limiter tests, old storage self-test, wrapper resume and status using temporary spool/synthetic response, Python syntax, ZIP integrity. No live MITRE calls, actual user spool or Windows lock tested in authoring environment. No PostgreSQL changes, grants or publication. Not yet a distributed multi-source scheduler or release-pinned snapshot.
