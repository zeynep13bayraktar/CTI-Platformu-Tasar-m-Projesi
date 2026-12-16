"""4.4.E: isolated, process-local bearer sessions; not an HTTP dependency yet."""
from dataclasses import dataclass, field
import getpass
import hashlib
import re
import secrets
from threading import Lock
import time
import warnings

from api.auth_verify_dev import Principal, authenticate

SESSION_SECONDS = 1800
MAX_SESSIONS = 128
MAX_PER_USER = 8
_TOKEN_PATTERN = re.compile(r'[A-Za-z0-9_-]{43}', re.ASCII)


class InvalidSession(Exception):
    pass


class SessionCapacity(Exception):
    pass


@dataclass(frozen=True)
class Session:
    principal: Principal
    expires_at: float  # monotonic clock; never persisted or returned as wall time


@dataclass(frozen=True)
class IssuedSession:
    access_token: str = field(repr=False)
    expires_in: int = SESSION_SECONDS
    token_type: str = 'bearer'


def token_key(token):
    if not isinstance(token, str) or _TOKEN_PATTERN.fullmatch(token) is None:
        raise InvalidSession('Invalid session')
    return hashlib.sha256(token.encode('ascii')).hexdigest()


class SessionStore:
    """Only call issue() with a Principal returned by trusted authentication.

    This is not an authorization check. Future HTTP wiring must revalidate
    the database actor and current identity, and use its own DB connection.
    """
    def __init__(self, *, clock=time.monotonic, token_factory=None):
        self._clock = clock
        self._token_factory = token_factory or (lambda: secrets.token_urlsafe(32))
        self._sessions = {}
        self._lock = Lock()

    def _prune_locked(self, now):
        for key, session in tuple(self._sessions.items()):
            if session.expires_at <= now:
                del self._sessions[key]

    def issue(self, principal):
        if type(principal) is not Principal:
            raise TypeError('Authenticated principal required')
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            if (len(self._sessions) >= MAX_SESSIONS or
                sum(s.principal.user_id == principal.user_id
                    for s in self._sessions.values()) >= MAX_PER_USER):
                raise SessionCapacity('Session limit reached')
            for _ in range(4):
                token = self._token_factory()
                key = token_key(token)
                if key not in self._sessions:
                    self._sessions[key] = Session(principal, now + SESSION_SECONDS)
                    return IssuedSession(token)
            raise SessionCapacity('Session creation unavailable')

    def resolve(self, token):
        key = token_key(token)
        with self._lock:
            self._prune_locked(self._clock())
            session = self._sessions.get(key)
            if session is None:
                raise InvalidSession('Invalid session')
            return session.principal

    def logout(self, token):
        key = token_key(token)
        with self._lock:
            self._prune_locked(self._clock())
            if self._sessions.pop(key, None) is None:
                raise InvalidSession('Invalid session')

    def revoke_user(self, user_id):
        """Trusted internal lifecycle operation, not a public endpoint."""
        if type(user_id) is not int or user_id <= 0:
            raise ValueError('Invalid user ID')
        with self._lock:
            self._prune_locked(self._clock())
            keys = [key for key, session in self._sessions.items()
                    if session.principal.user_id == user_id]
            for key in keys:
                del self._sessions[key]
            return len(keys)


def expect_invalid(store, token):
    try:
        store.resolve(token)
    except InvalidSession:
        return
    raise RuntimeError('unexpected_session_acceptance')


def main():
    warnings.simplefilter('error', getpass.GetPassWarning)
    store = SessionStore()
    expected = {1: 'demo@example.invalid', 900000000441: 'analyst@example.invalid',
                900000000442: 'foreign@example.invalid'}
    issued = {}
    principals = {}
    for uid, email in expected.items():
        password = getpass.getpass(f'APPLICATION password for {email}: ')
        try:
            principal = authenticate(email, password)
        finally:
            del password
        if principal.user_id != uid or principal.email != email:
            raise RuntimeError('principal_mismatch')
        principals[uid] = principal
        issued[uid] = store.issue(principal).access_token
        print(f'E01 PASS - user={uid} authenticated session issued')
    if len(set(issued.values())) != 3:
        raise RuntimeError('duplicate_token')
    for uid, token in issued.items():
        if store.resolve(token) != principals[uid]:
            raise RuntimeError('session_identity_mismatch')
    print('E02 PASS - three independent sessions resolve to their own principals')
    store.logout(issued[1])
    expect_invalid(store, issued[1])
    for uid in (900000000441, 900000000442):
        if store.resolve(issued[uid]) != principals[uid]:
            raise RuntimeError('unrelated_session_changed')
    print('E03 PASS - demo logout leaves both other users authenticated')
    second = store.issue(principals[900000000441]).access_token
    if store.revoke_user(900000000441) != 2:
        raise RuntimeError('revoke_count_mismatch')
    expect_invalid(store, second)
    expect_invalid(store, issued[900000000441])
    if store.resolve(issued[900000000442]) != principals[900000000442]:
        raise RuntimeError('foreign_session_changed')
    print('E04 PASS - user revocation removes only the selected user sessions')
    expect_invalid(SessionStore(), issued[900000000442])
    store.logout(issued[900000000442])
    print('E05 PASS - fresh store rejects old token; test sessions cleaned up')
    print('4.4.E DEV SESSION VERIFICATION COMPLETE - HTTP AUTH UNCHANGED')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', type(exc).__name__)
        raise SystemExit(1) from None
