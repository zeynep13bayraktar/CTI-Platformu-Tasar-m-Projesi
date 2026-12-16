# 4.4.D — Development-only dynamic password verification

Additive files; existing HTTP routes and legacy demo authentication remain unchanged. Requires the installed 4.4.B vault and completed 4.4.C fixtures. Run only against the local cti_api_dev cluster (127.0.0.1:55432), with FastAPI and React stopped.

1. `python -m unittest api.test_auth_users_dev api.test_auth_verify_dev -v` (25 tests).
2. `python -m api.auth_verify_dev` — enter the three APPLICATION passwords locally at the hidden prompts, not database passwords. Never send them in chat or terminal arguments.

The CLI checks the expected fixture emails and IDs, validates correct passwords, makes real read-only actor and role OID checks using the selected credential, rejects wrong application passwords and an unknown email. No DB or vault writes, tokens, or HTTP routes. A failure stops the CLI; existing records are not modified. Do not recreate users if a password is forgotten.

The reusable verifier rejects ambiguous email-only login, keeps passwords untrimmed, uses the existing PBKDF2-SHA256 600,000 iterations and compare_digest, and performs dummy hashing for unresolved well-formed credentials. It returns only identity metadata. Errors are generic; database/vault failures fail closed. Dummy hashing is not proof of identical end-to-end timing. Live actor checks are limited to the existing check_actor contract; email and organization metadata come from the provisioned vault, not a new live catalog query. Revalidation of live identity/membership, session revocation, request-bound DB connections, and throttling must precede multi-user HTTP exposure. No production identity-provider or secret rotation implementation is included.

25 local unit tests passed, using mocked DB checks and test-only encryption; actual Windows DPAPI and live PostgreSQL must be verified on the user's machine.
