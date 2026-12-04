CTI v2 full backup and isolated migration rehearsal ONLY.
Run from CTI_py_entegrasyonu:
.\.venv\Scripts\python.exe .\CTI_V2_GECIS_PROVASI\cti_v2_gecis_provasi.py
Stop all project ingestion or editing before the backup. Source 5432 is read-only.
Backup and report retained in sibling folder CTI_v2_Gecis_Yedegi_*. Do not upload backup.
Restore to isolated local cluster 55432; all 22 SQL files unchanged, no synthetic users or data.
Old rows compared using original columns; catalog additions allowed but previous rows must remain.
The backup contains database data, not a complete cluster backup; CTI NOLOGIN role metadata recorded, no passwords.
No live migration runner is included. Production setup, IdP, TLS, vault and endpoint checks remain open.
Send terminal output only. Do not publish backup or local data.
