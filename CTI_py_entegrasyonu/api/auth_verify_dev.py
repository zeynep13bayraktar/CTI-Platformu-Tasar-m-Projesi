"""4.4.D: offline development authentication verification; no HTTP wiring."""
from dataclasses import dataclass
import getpass
import hashlib
import hmac
import secrets
import warnings

from api.auth_users_dev import (
    ITERATIONS, actual_store, check_actor, normalize_email, resolve_email,
    validate_records,
)

_DUMMY_SALT = secrets.token_bytes(32)
_DUMMY_HASH = secrets.token_hex(32)


class InvalidCredentials(Exception):
    """Uniform rejection for invalid application credentials."""


class AuthenticationUnavailable(Exception):
    """Internal failure; never expose the underlying exception to callers."""


@dataclass(frozen=True)
class Principal:
    user_id: int
    organization_id: int
    email: str
    db_role: str
    db_role_oid: int


def derive(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS).hex()


def load_records():
    return actual_store().load_all()


def authenticate(email, password, *, loader=load_records, actor_check=check_actor):
    # Limit input before hashing. Do not trim or normalize passwords.
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        raise InvalidCredentials('Invalid credentials')
    try:
        password.encode('utf-8')
        normalized = normalize_email(email) if isinstance(email, str) and len(email) <= 254 else None
    except (RuntimeError, UnicodeError):
        normalized = None
    try:
        records = validate_records(list(loader()))
        record = resolve_email(records, normalized) if normalized is not None else None
        salt = bytes.fromhex(record.salt) if record is not None else _DUMMY_SALT
        expected = record.password_hash if record is not None else _DUMMY_HASH
        try:
            valid = hmac.compare_digest(derive(password, salt), expected)
        except UnicodeError:
            raise InvalidCredentials('Invalid credentials') from None
    except InvalidCredentials:
        raise
    except Exception:
        raise AuthenticationUnavailable('Authentication unavailable') from None
    if record is None or not valid:
        raise InvalidCredentials('Invalid credentials')
    # No fallback to the demo role. Only the matched user's stored credential.
    try:
        oid = actor_check(record.db_role, record.db_password, record.user_id, record.db_role_oid)
        if type(oid) is not int or oid != record.db_role_oid:
            raise RuntimeError('role_oid_mismatch')
    except Exception:
        raise AuthenticationUnavailable('Authentication unavailable') from None
    return Principal(record.user_id, record.organization_id, record.email,
                     record.db_role, record.db_role_oid)


def main():
    warnings.simplefilter('error', getpass.GetPassWarning)
    records = load_records()
    expected = {1:'demo@example.invalid', 900000000441:'analyst@example.invalid',
                900000000442:'foreign@example.invalid'}
    if {r.user_id:r.email for r in records} != expected:
        raise RuntimeError('unexpected_fixture_set')
    for uid, email in expected.items():
        password = getpass.getpass(f'APPLICATION password for {email}: ')
        principal = authenticate(email, password)
        if principal.user_id != uid or principal.email != email:
            raise RuntimeError('principal_mismatch')
        print(f'D01 PASS - user={uid} role={principal.db_role} actor and OID verified')
        # Different from the supplied valid password; never print either value.
        wrong = secrets.token_urlsafe(32)
        while wrong == password:
            wrong = secrets.token_urlsafe(32)
        for addr, pw in ((email, wrong), ('unknown@example.invalid', password)):
            try:
                authenticate(addr, pw)
            except InvalidCredentials:
                pass
            else:
                raise RuntimeError('unexpected_login_acceptance')
        del password, wrong
        print(f'D02 PASS - user={uid} wrong password and unknown email rejected')
    print('4.4.D DEV PASSWORD VERIFICATION COMPLETE - HTTP AUTH UNCHANGED')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', type(exc).__name__)
        raise SystemExit(1) from None
