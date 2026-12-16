# 4.4.B — development credential store

Only the isolated `cti_api_dev`, port 55432, loopback. Copy the two Python files under `api/` into the existing backend. Neither replaces an existing file. Stop FastAPI during enrollment. Run from project root with existing venv:

```
python -m unittest api.test_auth_users_dev -v
python -m api.auth_users_dev --migrate-demo
python -m api.auth_users_dev --verify-demo
```

The migration reads the existing `auth_dev.dpapi` with existing DPAPI implementation, checks the real PostgreSQL session and actor, and publishes a new encrypted file in `%LOCALAPPDATA%\ELS_CTI_api_v1\auth_users_dev_v1\user_1.dpapi`. The legacy credential stays unchanged. No password prompt, no DB mutation, no HTTP endpoint changes. Only identical pre-existing record is accepted on retry; different records are not overwritten. New files are published using a same-directory hard link (NTFS or another filesystem with hard-link support). Enrollment is a single offline operator workflow; no concurrent enrollment, credential rotation or deletion mechanism yet.

Data model: unique user_id, role, role OID and organization/email pair. E-mail-only lookup refuses ambiguous matches instead of selecting a tenant. Demo organization and email come from the supplied A1 output; live actor ID and PostgreSQL role OID are checked. Actual application metadata refresh, authorization and account lifecycle checks must be integrated before enabling multi-user HTTP auth. Uses the existing PBKDF2-SHA256 verifier (600000 iterations), no plaintext application password stored. PostgreSQL credential is recoverable by the Windows identity running the app via DPAPI. DPAPI is not a security boundary against code already running as that Windows user. No production credential manager or new identity provider is installed. Do not commit the local vault or backup its decrypted contents to Git.

Unit tests use a fake protector and synthetic credentials only, not DPAPI or PostgreSQL. Run the two CLI commands for actual Windows/DB verification. The old demo login is still the only HTTP login until subsequent stages; never activate a second HTTP user while STIX still uses a fixed role.
