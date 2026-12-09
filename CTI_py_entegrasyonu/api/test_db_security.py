import psycopg

from api.auth_dev import (
    load_credentials,
    HOST,
    PORT,
    DB,
    ROLE,
    USER_ID
)

passed = 0
failed = 0


def check(name, condition):
    global passed, failed

    if condition:
        passed += 1
        print(f"PASS: {name}")
    else:
        failed += 1
        print(f"FAIL: {name}")


def main():

    if (HOST, PORT, DB) != (
        "127.0.0.1", 55432, "cti_api_dev"
    ):
        raise SystemExit("Wrong test environment")

    credentials = load_credentials()

    with psycopg.connect(
        host=HOST,
        hostaddr=HOST,
        port=PORT,
        dbname=DB,
        user=ROLE,
        password=credentials["db_password"],
        connect_timeout=8,
        options=(
            "-c default_transaction_read_only=on "
            "-c statement_timeout=30000 "
            "-c default_transaction_isolation=read\\ committed"
        )
    ) as conn:

        def scalar(sql, params=None):
            return conn.execute(
                sql, params
            ).fetchone()[0]

        identity = conn.execute("""
            SELECT
                current_database(),
                current_setting('port'),
                session_user,
                current_user,
                cti.v2_actor_id(),
                current_setting('transaction_read_only')
        """).fetchone()

        check(
            "Database identity",
            identity == (
                DB, str(PORT), ROLE, ROLE, USER_ID, "on"
            )
        )

        if identity != (
            DB, str(PORT), ROLE, ROLE, USER_ID, "on"
        ):
            raise SystemExit("Identity check failed")

        # Ayricalikli PostgreSQL yetkileri

        elevated = scalar("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_roles
                WHERE pg_has_role(
                    session_user, oid, 'MEMBER'
                )
                AND (
                    rolsuper
                    OR rolcreaterole
                    OR rolcreatedb
                    OR rolreplication
                    OR rolbypassrls
                )
            )
        """)

        check("No elevated privileges", elevated is False)

        check(
            "Tenant reader privileges inherited",
            scalar("""
                SELECT pg_has_role(
                    session_user,
                    'cti_tenant_reader',
                    'USAGE'
                )
            """) is True
        )

        check(
            "Cannot SET ROLE to tenant reader",
            scalar("""
                SELECT pg_has_role(
                    session_user,
                    'cti_tenant_reader',
                    'SET'
                )
            """) is False
        )

        check(
            "No lifecycle operator membership",
            scalar("""
                SELECT pg_has_role(
                    session_user,
                    'cti_v2_lifecycle_operator',
                    'MEMBER'
                )
            """) is False
        )

        # Kritik tablolarda dogrudan yazma yetkisi

        protected_tables = [
            "cti.users",
            "cti.stix_object_versions",
            "cti.stix_objects",
            "cti.object_access_policies",
            "cti.marking_share_rules",
            "cti.v2_marking_clearances",
            "cti.v2_org_user_roles",
            "cti.v2_db_actor_bindings",
            "cti.v2_org_memberships",
            "cti.raw_documents"
        ]

        for table in protected_tables:

            writable = scalar("""
                SELECT
                    has_any_column_privilege(
                        %s, 'INSERT'
                    )
                    OR has_any_column_privilege(
                        %s, 'UPDATE'
                    )
                    OR has_table_privilege(
                        %s, 'DELETE'
                    )
                    OR has_table_privilege(
                        %s, 'TRUNCATE'
                    )
            """, (table, table, table, table))

            check(
                f"No direct write: {table}",
                writable is False
            )

        # RLS kontrolleri

        check(
            "STIX RLS active",
            scalar("""
                SELECT row_security_active(
                    'cti.stix_object_versions'::regclass
                )
            """) is True
        )

        check(
            "Allowed STIX version",
            scalar("""
                SELECT EXISTS (
                    SELECT 1
                    FROM cti.stix_object_versions
                    WHERE version_id = 26705
                )
            """) is True
        )

        check(
            "Restricted STIX versions hidden",
            scalar("""
                SELECT count(*)
                FROM cti.stix_object_versions
                WHERE version_id IN (4, 5, 6)
            """) == 0
        )

        check(
            "Source documents hidden",
            scalar("""
                SELECT EXISTS (
                    SELECT 1
                    FROM cti.raw_documents
                )
            """) is False
        )

        check(
            "Source records hidden",
            scalar("""
                SELECT EXISTS (
                    SELECT 1
                    FROM cti.data_sources
                )
            """) is False
        )

    print("\n========== DB SECURITY SUMMARY ==========")
    print("Total :", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()