import argparse
import ctypes as C
from ctypes import wintypes as W
import getpass
import os
import stat
import tempfile
import warnings
from pathlib import Path

import psycopg


HOST = "127.0.0.1"
PORT = 5432
DB = "cti_platformu_vt"
ROLE = "cti_api_demo_login"

ENTROPY = (
    f"els-cti-api-v1/{HOST}:{PORT}/{DB}/{ROLE}"
).encode("ascii")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Blob(C.Structure):
    _fields_ = [
        ("cbData", W.DWORD),
        ("pbData", C.c_void_p)
    ]


def dpapi(data, protect):
    require(os.name == "nt", "Windows_required")
    require(0 < len(data) <= 65536, "invalid_blob_size")

    crypt = C.WinDLL("crypt32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)

    ptr = C.POINTER(Blob)

    crypt.CryptProtectData.argtypes = [
        ptr, W.LPCWSTR, ptr, C.c_void_p,
        C.c_void_p, W.DWORD, ptr
    ]
    crypt.CryptProtectData.restype = W.BOOL

    crypt.CryptUnprotectData.argtypes = [
        ptr, C.c_void_p, ptr, C.c_void_p,
        C.c_void_p, W.DWORD, ptr
    ]
    crypt.CryptUnprotectData.restype = W.BOOL

    kernel.LocalFree.argtypes = [C.c_void_p]
    kernel.LocalFree.restype = C.c_void_p

    a = C.create_string_buffer(data)
    b = C.create_string_buffer(ENTROPY)

    ib = Blob(len(data), C.addressof(a))
    eb = Blob(len(ENTROPY), C.addressof(b))
    ob = Blob()

    try:
        function = (
            crypt.CryptProtectData
            if protect
            else crypt.CryptUnprotectData
        )

        ok = function(
            C.byref(ib), None, C.byref(eb),
            None, None, 1, C.byref(ob)
        )

        if not ok:
            raise C.WinError(C.get_last_error())

        require(
            ob.pbData and 0 < ob.cbData <= 65536,
            "invalid_dpapi_output"
        )

        return C.string_at(ob.pbData, ob.cbData)

    finally:
        C.memset(C.addressof(a), 0, C.sizeof(a))

        if ob.pbData:
            C.memset(ob.pbData, 0, ob.cbData)
            kernel.LocalFree(ob.pbData)


def plain_path(path, directory=False):
    s = path.lstat()

    require(
        not path.is_symlink()
        and not (
            getattr(s, "st_file_attributes", 0) & 0x400
        ),
        "reparse_point_refused"
    )

    require(
        stat.S_ISDIR(s.st_mode)
        if directory
        else stat.S_ISREG(s.st_mode),
        "unexpected_file_type"
    )

    return path


def vault_path():
    require(os.name == "nt", "Windows_required")

    base = Path(os.environ["LOCALAPPDATA"])
    require(base.is_absolute(), "invalid_LOCALAPPDATA")
    plain_path(base, True)

    return base / "ELS_CTI_api_v1"


def valid_password(password):
    return (
        len(password) >= 20
        and all(33 <= ord(c) <= 126 for c in password)
    )


def load_password():
    root = plain_path(vault_path(), True)
    path = plain_path(root / "api_demo.dpapi")

    require(
        0 < path.stat().st_size <= 65536,
        "invalid_blob_size"
    )

    password = dpapi(
        path.read_bytes(), False
    ).decode("ascii")

    require(valid_password(password), "invalid_password")

    return password


def open_connection(password=None):
    if password is None:
        password = load_password()

    require(
        not any(
            key.upper().startswith("PG")
            for key in os.environ
        ),
        "unexpected_postgresql_environment"
    )

    conn = psycopg.connect(
        host=HOST,
        hostaddr=HOST,
        port=PORT,
        dbname=DB,
        user=ROLE,
        password=password,
        connect_timeout=8,
        application_name="cti_api",
        options=(
            "-c default_transaction_read_only=on "
            "-c statement_timeout=10000 "
            "-c lock_timeout=3000 "
            "-c default_transaction_isolation=read\\ committed"
        )
    )

    try:
        row = conn.execute("""
            SELECT
                current_database(),
                session_user,
                current_user,
                current_setting('transaction_read_only'),
                current_setting('transaction_isolation')
        """).fetchone()

        require(
            row == (DB, ROLE, ROLE, "on", "read committed"),
            "session_identity_mismatch"
        )

        attributes = conn.execute("""
            SELECT
                rolcanlogin,
                rolsuper,
                rolcreaterole,
                rolcreatedb,
                rolreplication,
                rolbypassrls
            FROM pg_roles
            WHERE rolname = current_user
        """).fetchone()

        require(
            attributes == (
                True, False, False, False, False, False
            ),
            "unexpected_role_attributes"
        )

        return conn

    except BaseException:
        conn.close()
        raise


def verify(password=None):
    with open_connection(password) as conn:

        actor = conn.execute(
            "SELECT cti.v2_actor_id()"
        ).fetchone()[0]

        count = conn.execute("""
            SELECT count(*)
            FROM cti.list_tenant_stix_versions(false, 10)
        """).fetchone()[0]

        require(
            actor is None and count == 0,
            "unexpected_data_access"
        )

    print("OK: PostgreSQL baglantisi")
    print("OK: Oturum kimligi ve rol guvenligi")
    print("OK: Kimlik eslemesi olmadan veri erisimi yok")


def enroll():
    root = vault_path()

    root.mkdir(exist_ok=True)
    plain_path(root, True)

    target = root / "api_demo.dpapi"

    require(
        not target.exists() and not target.is_symlink(),
        "vault_already_exists_use_verify"
    )

    with warnings.catch_warnings():
        warnings.simplefilter(
            "error", getpass.GetPassWarning
        )

        password = getpass.getpass(
            "Mevcut API hesap parolasi: "
        )

        confirmation = getpass.getpass(
            "Parolayi tekrar gir: "
        )

    require(
        password == confirmation
        and valid_password(password),
        "password_validation_failed"
    )

    verify(password)

    encrypted = dpapi(password.encode("ascii"), True)

    require(
        password.encode("ascii") not in encrypted,
        "plaintext_found_in_blob"
    )

    fd, name = tempfile.mkstemp(
        prefix=".api_", dir=root
    )

    temp = Path(name)

    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encrypted)
            f.flush()
            os.fsync(f.fileno())

        temp.rename(target)

    finally:
        if temp.exists():
            temp.unlink()

    print("OK: Parola DPAPI ile sifrelendi")
    print("OK: Parola proje disinda saklandi")


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(
        required=True
    )

    group.add_argument("--enroll", action="store_true")
    group.add_argument("--verify", action="store_true")

    args = parser.parse_args()

    if args.enroll:
        enroll()

    elif args.verify:
        verify()
        print("OK: DPAPI parola deposu dogrulandi")


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("HATA:", type(exc).__name__)
        print("SQLSTATE:", getattr(exc, "sqlstate", None))
        raise SystemExit(1)