import getpass
import os
import secrets
import warnings
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql


HOST = "127.0.0.1"
PORT = 55432
DB = "cti_api_dev"
OPERATOR = "cti_api_lifecycle_login"

EMAIL = "demo@example.invalid"
SUBJECT = "dev:demo-user"

warnings.simplefilter("error", getpass.GetPassWarning)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def connect(user, password):
    return psycopg.connect(
        host=HOST,
        hostaddr=HOST,
        port=PORT,
        dbname=DB,
        user=user,
        password=password,
        connect_timeout=8,
        options="-c default_transaction_isolation=read\\ committed"
    )


def main():
    admin_password = getpass.getpass(
        "TEST PostgreSQL postgres parolasi: "
    )

    operator_password = secrets.token_hex(32)
    authorization_id = uuid4()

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

        require(
            admin.execute(
                "SELECT count(*) FROM cti.users"
            ).fetchone()[0] == 0,
            "users_already_exist"
        )

        require(
            admin.execute("""
                SELECT cti.v2_operator_role_eligible(oid)
                       AND NOT rolcanlogin
                FROM pg_roles
                WHERE rolname = %s
            """, (OPERATOR,)).fetchone() == (True,),
            "operator_not_eligible"
        )

        print("OK: Izole test ortami dogrulandi")

        admin.execute(
            "SELECT cti.v2_lifecycle_maintenance_gate()"
        )

        verifier = admin.pgconn.encrypt_password(
            operator_password.encode("ascii"),
            OPERATOR.encode("ascii"),
            b"scram-sha-256"
        ).decode("ascii")

        admin.execute(
            sql.SQL(
                "ALTER ROLE {} LOGIN PASSWORD {}"
            ).format(
                sql.Identifier(OPERATOR),
                sql.Literal(verifier)
            )
        )

        admin.execute("""
            INSERT INTO cti.v2_operator_authorizations (
                id, db_role, role_oid,
                valid_from, valid_until,
                issued_by, evidence_a,
                evidence_b, reason
            )
            SELECT
                %s, rolname, oid,
                statement_timestamp(),
                statement_timestamp() + interval '30 minutes',
                session_user, %s, %s,
                'TEST ONLY - synthetic authorization'
            FROM pg_roles
            WHERE rolname = %s
        """, (
            authorization_id,
            uuid4(),
            uuid4(),
            OPERATOR
        ))

        admin.commit()

        try:
            print("OK: Gecici test operator yetkisi")

            with connect(
                OPERATOR, operator_password
            ) as operator:

                identity = operator.execute("""
                    SELECT current_database(),
                           current_setting('port'),
                           session_user
                """).fetchone()

                require(
                    identity == (DB, str(PORT), OPERATOR),
                    "wrong_operator_session"
                )

                user_id = operator.execute("""
                    SELECT cti.v2_create_account(
                        %s, %s, %s, %s, %s
                    )
                """, (
                    1,
                    EMAIL,
                    SUBJECT,
                    "TEST ONLY - first API demo user",
                    uuid4()
                )).fetchone()[0]

            print("OK: Ilk test kullanicisi olusturuldu")
            print("User ID:", user_id)

        finally:
            admin.rollback()

            admin.execute(
                "SELECT cti.v2_lifecycle_maintenance_gate()"
            )

            admin.execute("""
                UPDATE cti.v2_operator_authorizations
                SET revoked_at = clock_timestamp(),
                    revoked_by = session_user,
                    revoke_evidence = %s,
                    revoke_evidence_b = %s,
                    revoke_reason = 'TEST ONLY - bootstrap completed'
                WHERE id = %s
                  AND revoked_at IS NULL
            """, (
                uuid4(),
                uuid4(),
                authorization_id
            ))

            admin.execute(
                sql.SQL(
                    "ALTER ROLE {} NOLOGIN PASSWORD NULL"
                ).format(
                    sql.Identifier(OPERATOR)
                )
            )

            admin.commit()

            print("OK: Operator yetkisi iptal edildi")
            print("OK: Operator hesabi girise kapatildi")

        user = admin.execute("""
            SELECT id, email, organization_id, is_active
            FROM cti.users
            WHERE auth_subject = %s
        """, (SUBJECT,)).fetchone()

        print("Kullanici:", user)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("HATA:", type(exc).__name__)
        print("SQLSTATE:", getattr(exc, "sqlstate", None))
        raise SystemExit(1)