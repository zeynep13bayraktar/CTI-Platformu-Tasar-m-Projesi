CTI 30.9: read-only preflight, offline. Extract next to CTI_30_8_MITRE_Bundle and CTI_30_7_MITRE_Toplayici.
Run from CTI_py_entegrasyonu:
.\.venv\Scripts\python.exe .\CTI_30_9_Aktarim_Onkontrol\cti_30_9_onkontrol.py
Enter PostgreSQL password locally, never in chat. Close collectors first.
No source registrations, schema/data modifications or permissions. No network downloads. SQLite sources read-only. Local plan.json contains STIX IDs and evidence hashes; no password. Send terminal SUMMARY, not full plan.
Only previous validation cache is checked; not a fresh validator run. Bundle publication requires separately tested review support. Existing source type remains taxii.
