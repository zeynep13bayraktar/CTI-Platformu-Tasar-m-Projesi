"""Development-only per-user credential storage; not wired to HTTP endpoints."""
from dataclasses import dataclass, field, asdict
from pathlib import Path
import argparse
import json
import os
import re
import tempfile

HOST = '127.0.0.1'
PORT = 55432
DB = 'cti_api_dev'
ITERATIONS = 600_000
MAX_BLOB = 65536
FORMAT = 'els-cti-auth-users-dev-v1'
DEMO_ID = 1
DEMO_ORG = 1
DEMO_EMAIL = 'demo@example.invalid'
DEMO_ROLE = 'cti_api_demo_login'


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def normalize_email(value):
    require(isinstance(value, str), 'invalid_email')
    value = value.strip().lower()
    require(0 < len(value) <= 254 and value.isascii()
            and re.fullmatch(r'[^\s@]+@[^\s@]+', value), 'invalid_email')
    return value


def positive_id(value):
    return type(value) is int and 0 < value <= 9223372036854775807


@dataclass(frozen=True)
class Credential:
    user_id: int
    organization_id: int
    email: str
    db_role: str
    db_role_oid: int
    salt: str = field(repr=False)
    password_hash: str = field(repr=False)
    db_password: str = field(repr=False)

    def __post_init__(self):
        require(positive_id(self.user_id) and positive_id(self.organization_id), 'invalid_id')
        require(type(self.db_role_oid) is int and 0 < self.db_role_oid <= 4294967295, 'invalid_oid')
        require(normalize_email(self.email) == self.email, 'noncanonical_email')
        require(isinstance(self.db_role, str) and re.fullmatch(r'cti_api_[a-z0-9_]{1,55}', self.db_role), 'invalid_db_role')
        require(isinstance(self.salt, str) and re.fullmatch(r'[0-9a-f]{64}', self.salt), 'invalid_salt')
        require(isinstance(self.password_hash, str) and re.fullmatch(r'[0-9a-f]{64}', self.password_hash), 'invalid_hash')
        require(isinstance(self.db_password, str) and 20 <= len(self.db_password) <= 512
                and all(33 <= ord(c) <= 126 for c in self.db_password), 'invalid_db_password')


def encode(record):
    return json.dumps({'format': FORMAT, 'database': DB, 'port': PORT,
                       'iterations': ITERATIONS, 'credential': asdict(record)},
                      ensure_ascii=True, separators=(',', ':')).encode('ascii')


def decode(data):
    require(0 < len(data) <= MAX_BLOB, 'invalid_plain_size')
    envelope = json.loads(data)
    require(isinstance(envelope, dict) and set(envelope) == {'format','database','port','iterations','credential'}, 'invalid_envelope')
    require((envelope['format'], envelope['database'], envelope['port'], envelope['iterations']) == (FORMAT, DB, PORT, ITERATIONS), 'invalid_context')
    return Credential(**envelope['credential'])


def validate_records(records):
    for key in ('user_id', 'db_role', 'db_role_oid'):
        vals = [getattr(r, key) for r in records]
        require(len(vals) == len(set(vals)), 'duplicate_' + key)
    keys = [(r.organization_id, r.email) for r in records]
    require(len(keys) == len(set(keys)), 'duplicate_org_email')
    return records


def resolve_email(records, email, organization_id=None):
    email = normalize_email(email)
    matches = [r for r in records if r.email == email and
               (organization_id is None or r.organization_id == organization_id)]
    # Email-only login never selects an arbitrary tenant.
    return matches[0] if len(matches) == 1 else None


class Store:
    def __init__(self, root, protect, path_check):
        self.root = Path(root)
        self.protect = protect
        self.path_check = path_check
        self.path_check(self.root, True)

    def load_all(self):
        self.path_check(self.root, True)
        result = []
        for path in sorted(self.root.glob('user_*.dpapi')):
            self.path_check(path, False)
            require(0 < path.stat().st_size <= MAX_BLOB, 'invalid_blob_size')
            record = decode(self.protect(path.read_bytes(), False))
            require(path.name == f'user_{record.user_id}.dpapi', 'filename_identity_mismatch')
            result.append(record)
        return validate_records(result)

    def add(self, record):
        # Offline single-operator enrollment only; no concurrent writers supported.
        validate_records([*self.load_all(), record])
        target = self.root / f'user_{record.user_id}.dpapi'
        blob = self.protect(encode(record), True)
        require(0 < len(blob) <= MAX_BLOB, 'invalid_encrypted_size')
        require(record.db_password.encode('ascii') not in blob, 'plaintext_password_in_blob')
        fd, name = tempfile.mkstemp(prefix='.auth_', dir=self.root)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            # Same-volume hard link: atomic publication, no replacement.
            os.link(name, target)
        finally:
            Path(name).unlink(missing_ok=True)
        return target


def actual_store(create=False):
    from api.db import dpapi, vault_path, plain_path
    base = plain_path(vault_path(), True)
    root = base / 'auth_users_dev_v1'
    if create:
        root.mkdir(exist_ok=True)
    return Store(root, dpapi, plain_path)


def check_actor(role, password, user_id, expected_oid=None):
    import psycopg
    require(not any(k.upper().startswith('PG') for k in os.environ), 'unexpected_pg_environment')
    with psycopg.connect(host=HOST, hostaddr=HOST, port=PORT, dbname=DB,
                         user=role, password=password, connect_timeout=8,
                         application_name='cti_auth_users_dev',
                         options='-c default_transaction_read_only=on -c statement_timeout=10000 -c lock_timeout=3000 -c default_transaction_isolation=read\\ committed') as conn:
        row = conn.execute('''SELECT current_database(), current_setting('port'),
              session_user, current_user, cti.v2_actor_id(),
              current_setting('transaction_read_only'), current_setting('transaction_isolation'),
              r.oid, r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolcreaterole,
              r.rolcreatedb, r.rolreplication,
              pg_has_role(r.oid, 'cti_tenant_reader'::regrole, 'USAGE')
              FROM pg_roles r WHERE r.rolname = session_user''').fetchone()
        require(row is not None and row[:7] == (DB, str(PORT), role, role, user_id, 'on', 'read committed'), 'actor_identity_mismatch')
        require(row[8:] == (True, False, False, False, False, False, True), 'unsafe_role_attributes')
        require(expected_oid is None or row[7] == expected_oid, 'role_oid_mismatch')
        return row[7]


def migrate_demo():
    from api.auth_dev import load_credentials, ITERATIONS as OLD_ITERATIONS
    require(OLD_ITERATIONS == ITERATIONS, 'legacy_hash_iterations_mismatch')
    old = load_credentials()
    require(set(old) == {'db_password', 'salt', 'password_hash'}, 'unexpected_legacy_format')
    oid = check_actor(DEMO_ROLE, old['db_password'], DEMO_ID)
    record = Credential(DEMO_ID, DEMO_ORG, DEMO_EMAIL, DEMO_ROLE, oid,
                        old['salt'], old['password_hash'], old['db_password'])
    store = actual_store(create=True)
    existing = [r for r in store.load_all() if r.user_id == DEMO_ID]
    if existing:
        require(existing[0] == record, 'existing_record_differs_no_overwrite')
        print('B01 PASS - identical demo record already exists')
    else:
        store.add(record)
        print('B01 PASS - encrypted demo record created')
    require(record in store.load_all(), 'roundtrip_mismatch')
    print('B02 PASS - encrypted record roundtrip; legacy vault unchanged')
    verify_demo()


def verify_demo():
    records = actual_store().load_all()
    record = resolve_email(records, DEMO_EMAIL, DEMO_ORG)
    require(record is not None and record.user_id == DEMO_ID and record.db_role == DEMO_ROLE, 'demo_record_missing')
    check_actor(record.db_role, record.db_password, record.user_id, record.db_role_oid)
    print('B03 PASS - actual PostgreSQL actor, role OID and read-only session verified')
    print(f'B04 PASS - {len(records)} credential record(s); identities unique')
    print('4.4.B DEV VAULT VERIFIED - HTTP AUTH UNCHANGED')


def main():
    p = argparse.ArgumentParser()
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--migrate-demo', action='store_true')
    group.add_argument('--verify-demo', action='store_true')
    args = p.parse_args()
    try:
        if args.migrate_demo:
            migrate_demo()
        else:
            verify_demo()
    except (Exception, KeyboardInterrupt) as exc:
        # Do not print exception text: it may include sensitive connection data.
        print('FAIL:', type(exc).__name__, 'SQLSTATE:', getattr(exc, 'sqlstate', None))
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
