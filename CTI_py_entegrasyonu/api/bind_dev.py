import getpass
import os
from pathlib import Path
from uuid import uuid4

from psycopg import sql

from api.bootstrap_dev import connect, require


ROLE = "cti_api_demo_login"
USER_ID = 1
DB = "cti_api_dev"
PORT = 55432


def main():
    admin_password = getpass.getpass(
        "TEST PostgreSQL postgres parolasi: "
    )

    demo_password = getpass.getpass(
        "Yeni TEST demo hesap parolasi: "
    )

    confirmation = getpass.getpass(
        "Parolayi tekrar gir: "
    )

    require(
        demo_password == confirmation
        and len(demo_password) >= 20
        and all(33 <= ord(c) <= 126 for c in demo_password)
        and demo_password != admin_password,
        "invalid_password"
    )

    with connect("postgres", admin_password) as admin:

        identity = admin.execute("""
            SELECT current_database(),
                   current_setting('port'),
                   session_user,
                   current_setting('data_directory')
        """).fetchone()

        expected_path = (
            Path(os.environ["LOCALAPPDATA"])
            / "ELS_CTI_api_dev"
            / "cluster_api"
        )

        require(
            identity[:3] == (DB, str(PORT), "postgres")
            and Path(identity[3]).resolve()
            == expected_path.resolve(),
            "wrong_database_environment"
        )

        admin.execute(
            "SELECT cti.v2_lifecycle_maintenance_gate()"
        )

        user = admin.execute("""
            SELECT id, organization_id, is_active, auth_subject
            FROM cti.users
            WHERE id = %s
        """, (USER_ID,)).fetchone()

        require(
            user == (USER_ID, 1, True, "dev:demo-user"),
            "unexpected_user"
        )

        require(
            admin.execute("""
                SELECT count(*)
                FROM cti.v2_db_actor_bindings
                WHERE db_role = %s OR user_id = %s
            """, (ROLE, USER_ID)).fetchone()[0] == 0,
            "binding_already_exists"
        )

        role = admin.execute("""
            SELECT
                rolcanlogin,
                rolsuper,
                rolbypassrls,
                rolcreaterole,
                rolcreatedb,
                rolreplication,
                pg_has_role(
                    oid,
                    'cti_tenant_reader'::regrole,
                    'USAGE'
                )
            FROM pg_roles
            WHERE rolname = %s
        """, (ROLE,)).fetchone()

        require(
            role == (
                False, False, False, False,
                False, False, True
            ),
            "unexpected_role_attributes"
        )

        print("OK: Izole test ortami dogrulandi")

        verifier = admin.pgconn.encrypt_password(
            demo_password.encode("ascii"),
            ROLE.encode("ascii"),
            b"scram-sha-256"
        ).decode("ascii")

        admin.execute(
            sql.SQL(
                "ALTER ROLE {} LOGIN PASSWORD {}"
            ).format(
                sql.Identifier(ROLE),
                sql.Literal(verifier)
            )
        )

        binding = admin.execute("""
            INSERT INTO cti.v2_db_actor_bindings (
                db_role, user_id, enabled
            )
            VALUES (%s, %s, true)
            RETURNING db_role, user_id, db_role_oid, enabled
        """, (ROLE, USER_ID)).fetchone()

        admin.execute("""
            INSERT INTO cti.audit_logs (
                organization_id,
                actor_kind,
                action,
                target_type,
                target_id,
                event_status,
                request_id,
                metadata
            )
            VALUES (
                1, 'service',
                'iam.binding.create',
                'user', %s, 'success', %s,
                jsonb_build_object(
                    'db_role', %s::text,
                    'operator_db_role', session_user,
                    'reason', 'TEST ONLY - API demo binding'
                )
            )
        """, (str(USER_ID), uuid4(), ROLE))

    print("OK: Test PostgreSQL hesabi etkinlestirildi")
    print("OK: Actor binding olusturuldu")
    print("Binding:", binding)

    with connect(ROLE, demo_password) as demo:

        demo.execute("SET TRANSACTION READ ONLY")

        result = demo.execute("""
            SELECT current_database(),
                   current_setting('port'),
                   session_user,
                   cti.v2_actor_id()
        """).fetchone()

        require(
            result == (DB, str(PORT), ROLE, USER_ID),
            "actor_identity_mismatch"
        )

        print("OK: Kullanici kimligi dogrulandi")
        print("Actor ID:", result[3])

        count = demo.execute("""
            SELECT count(*)
            FROM cti.list_tenant_stix_versions(false, 10)
        """).fetchone()[0]

        print("Erisilebilen STIX kaydi:", count)

        require(
            count == 0,
            "unexpected_data_access"
        )

    print("OK: Kimlik eslestirmesi basarili")
    print("OK: Yetki atanmadan STIX erisimi yok")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("HATA:", type(exc).__name__)
        print("SQLSTATE:", getattr(exc, "sqlstate", None))
        raise SystemExit(1)