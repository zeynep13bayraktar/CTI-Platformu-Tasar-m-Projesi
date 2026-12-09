import psycopg

from api.auth_dev import (
    load_credentials,
    HOST,
    PORT,
    DB,
    ROLE,
    USER_ID
)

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

    identity = conn.execute("""
        SELECT
            current_database(),
            current_setting('port'),
            session_user,
            current_user,
            cti.v2_actor_id(),
            current_setting('transaction_read_only')
    """).fetchone()

    if identity != (
        DB, str(PORT), ROLE, ROLE, USER_ID, "on"
    ):
        raise SystemExit("Unexpected database identity")

    print("Identity:", identity)

    rls_active = conn.execute("""
        SELECT row_security_active(
            'cti.stix_object_versions'::regclass
        )
    """).fetchone()[0]

    print("RLS active:", rls_active)

    allowed = conn.execute("""
        SELECT EXISTS (
            SELECT 1
            FROM cti.stix_object_versions
            WHERE version_id = 26705
        )
    """).fetchone()[0]

    print("Allowed version visible:", allowed)

    restricted = conn.execute("""
        SELECT count(*)
        FROM cti.stix_object_versions
        WHERE version_id IN (4, 5, 6)
    """).fetchone()[0]

    print("Restricted versions visible:", restricted)

    direct_count = conn.execute("""
        SELECT count(*)
        FROM cti.stix_object_versions
    """).fetchone()[0]

    print("Direct table visible count:", direct_count)

    function_count = conn.execute("""
        SELECT count(*)
        FROM cti.list_tenant_stix_versions(false, 100)
    """).fetchone()[0]

    print("Function visible count:", function_count)