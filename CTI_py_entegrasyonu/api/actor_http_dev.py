"""4.5.B: join hardened HTTP sessions to actor-bound read-only operations.
Loopback development app only. The sole new route is an identity/count probe.
"""
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.auth_http_hardened_dev import (
    create_app as create_auth_app, unauthorized, unavailable, revalidate,
)
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore, InvalidSession
from api.actor_db_dev import actor_connection

TITLE = 'CTI actor-bound API DEV 4.5.B'
PROBE_PATH = '/api/v1/dev/actor-check'


class ActorQueries:
    """Operations must be trusted server functions, not SQL supplied by clients.
    Never return a cursor, iterator or streaming response from an operation.
    """
    def __init__(self, sessions, connection=actor_connection):
        self.sessions = sessions
        self.connection = connection

    def run(self, token, operation):
        try:
            principal = self.sessions.resolve(token)
            with self.connection(principal) as conn:
                result = operation(conn, principal)
            # Context exit completes the final database identity check and closes
            # the connection. Recheck session after any potentially slow work.
            if self.sessions.resolve(token) != principal:
                raise InvalidSession('Invalid session')
            return result
        except InvalidSession:
            try:
                self.sessions.logout(token)
            except InvalidSession:
                pass
            raise unauthorized() from None
        except Exception:
            raise unavailable() from None


def _probe(conn, principal):
    row = conn.execute('''SELECT cti.v2_actor_id(),
        row_security_active('cti.stix_object_versions'::regclass),
        (SELECT count(*) FROM cti.stix_object_versions)''').fetchone()
    if (row is None or len(row) != 3 or row[0] != principal.user_id
            or row[1] is not True or type(row[2]) is not int or row[2] < 0):
        raise InvalidSession('Invalid database identity')
    return {'user_id': principal.user_id, 'organization_id': principal.organization_id,
            'rls_active': True, 'visible_versions': row[2]}


def create_app(*, verify=authenticate, validate=revalidate, store=None,
               connection=actor_connection):
    # The exact same store handles auth and data requests. No old app is mounted.
    sessions = store if store is not None else SessionStore()
    app = create_auth_app(verify=verify, validate=validate, store=sessions)
    app.title = TITLE
    app.version = '0.4.5'
    queries = ActorQueries(sessions, connection)
    bearer = HTTPBearer(auto_error=False)

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.get(PROBE_PATH, tags=['Development diagnostics'])
    def actor_check(token: str = Depends(token_of)):
        return queries.run(token, _probe)

    return app


app = create_app()
