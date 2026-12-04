CTI v2 LOCAL DATABASE INSTALLATION (not public production acceptance)
Close pgAdmin query tabs, Python collectors, services and other sessions to cti_platformu_vt; keep them closed until post-check completes. No automatic termination.
Run from CTI_py_entegrasyonu:
.\.venv\Scripts\python.exe .\CTI_V2_KURULUM\cti_v2_kurulum.py
Fresh backup + verified restore + atomic rehearsal precede the prompt. Exact confirmation: cti_platformu_vt KUR. Any other answer cancels.
Reference SQLs preserved byte-for-byte; runner changes only target database/port guards and removes first script's outer transaction boundary, making the entire install one transaction. No synthetic fixture or online bootstrap installed. New PostgreSQL roles are cluster-wide; no test DB changes intended. No full cluster backup; nine original CTI roles have metadata preserved, no passwords saved. A failed transaction can advance existing sequences; connection loss during commit requires checking actual state. Never rerun blindly or drop/restore database automatically. Keep backups private.
No public deployment, IdP, vault, TLS, TAXII integration or ingestion verified here.
