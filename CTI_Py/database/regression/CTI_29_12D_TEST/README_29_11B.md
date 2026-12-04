# 29.11B TEST ONLY
Runs 12 initial migrations and fixture, then 29.10C through 29.11B in disposable localhost cluster 55432. Source 5432 read-only. No real accounts or credentials. Never run SQL manually on production.

A retired binding is immutable and cannot be re-enabled, deleted or truncated through normal DML. New login names are required for credential renewal; same-account renewal is a trusted offline action, not self-service. Role OIDs are cluster-local; backups restored to another cluster require explicit verified role mapping and fresh bindings before access. Do not copy old OIDs into a production mapping blindly. Role reuse is denied by name+OID. A changed subject or home organization retires existing bindings; a different human requires offboarding and a new account, never simply replacing the subject. The migration backfill can invalidate pending proposals via existing triggers; deploy only after inventory and review. Existing PostgreSQL superuser can alter DDL and is outside the normal DML boundary.

This is not an IdP/login UI, production credential provisioning process, session termination service, or full regression. Existing results cannot be recalled; an old connection can persist until closed but a subsequent authorized RC query is denied after binding retirement. NOLOGIN blocks new connections; it is not session termination. Production migration/restore and audit requirements remain open.

Run: .\.venv\Scripts\python.exe .\CTI_29_11B_TEST\cti_v2_29_11b_test.py
