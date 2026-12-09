import getpass
import warnings

import psycopg
from psycopg import sql

HOST = "127.0.0.1"
PORT = 5432
DB = "cti_platformu_vt"
ROLE = "cti_api_demo_login"

warnings.simplefilter("error", getpass.GetPassWarning)


def main():
    admin_password = getpass.getpass("Postgres parolasi: ")
    api_password = getpass.getpass("Yeni API hesap parolasi: ")
    confirmation = getpass.getpass("Yeni API parolasini tekrar gir: ")

    if api_password != confirmation:
        raise ValueError("Parolalar eslesmiyor.")

    if (
        len(api_password) < 20
        or not all(33 <= ord(c) <= 126 for c in api_password)
        or api_password == admin_password
    ):
        raise ValueError("Parola kosullari saglanmadi.")

    with psycopg.connect(
        host=HOST,
        port=PORT,
        dbname=DB,
        user="postgres",
        password=admin_password,
        connect_timeout=8
    ) as conn:

        identity = conn.execute(
            "SELECT current_database(), session_user"
        ).fetchone()

        if identity != (DB, "postgres"):
            raise RuntimeError("Yanlis veritabani veya hesap.")

        verifier = conn.pgconn.encrypt_password(
            api_password.encode("ascii"),
            ROLE.encode("ascii"),
            b"scram-sha-256"
        ).decode("ascii")

        conn.execute(
            sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(ROLE),
                sql.Literal(verifier)
            )
        )

    print("OK: API hesap parolasi tanimlandi.")

    with psycopg.connect(
        host=HOST,
        port=PORT,
        dbname=DB,
        user=ROLE,
        password=api_password,
        connect_timeout=8,
        options=(
            "-c default_transaction_read_only=on "
            "-c statement_timeout=10000 "
            "-c default_transaction_isolation=read\\ committed"
        )
    ) as conn:

        result = conn.execute("""
            SELECT
                current_database(),
                session_user,
                current_user,
                current_setting('transaction_read_only'),
                current_setting('transaction_isolation')
        """).fetchone()

        print("Baglanti:", result)

        if result != (DB, ROLE, ROLE, "on", "read committed"):
            raise RuntimeError("Baglanti guvenlik kontrolu basarisiz.")

        actor = conn.execute(
            "SELECT cti.v2_actor_id()"
        ).fetchone()[0]

        print("Actor ID:", actor)

        count = conn.execute("""
            SELECT count(*)
            FROM cti.list_tenant_stix_versions(false, 10)
        """).fetchone()[0]

        print("Erisilebilen STIX kaydi:", count)

        if actor is not None or count != 0:
            raise RuntimeError("Beklenmeyen veri erisimi.")

    print("OK: PostgreSQL baglantisi basarili.")
    print("OK: Kimlik eslemesi olmadan veri erisimi yok.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("HATA:", type(exc).__name__)
        print("SQLSTATE:", getattr(exc, "sqlstate", None))
        raise SystemExit(1)