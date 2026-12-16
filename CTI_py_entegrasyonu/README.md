# 4.3.G - Test database only

Install once using 01_install_dev.sql. It commits if the assertions pass. Use 02_renew_dev.sql only to re-review the unchanged, fixed 31,795-version snapshot (24 hours). A changed source license, dataset or marking fails closed and requires a new reviewed migration. 03_revoke_dev.sql disables the exception without reverting schema. No production installation. All scripts require postgres on 127.0.0.1:55432 / cti_api_dev. Stop API and collectors during installation/renewal. Backup before installation.

This intentionally retains conservative statement-level whole-batch invalidation. Any write statement to the seven evidence tables, including a no-op, revokes approval; expiration is evaluated during reads and does not generate its own event automatically. Review events are in cti.v2_mitre_review_events_dev (separate from audit_logs; admin-only). Existing sharing functions and RLS remain unchanged. A later cross-session test must establish transaction visibility and renewal after a committed invalidation. Review the script before executing. Not a production IAM or publishing mechanism.

No PostgreSQL execution performed by author. The preceding F pilot was executed by the user. No automatic renewal; do not run if source changes have not been reviewed.
