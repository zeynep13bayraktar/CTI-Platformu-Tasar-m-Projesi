"""4.6.C: live self-only access profile, loopback development API."""
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from api.stix_search_actor_dev import create_app as create_stix_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore, InvalidSession

TITLE = 'CTI actor-bound access profile DEV 4.6.C'
ACCESS_PATH = '/api/v1/auth/access'
ACCESS_SQL = '''SELECT user_id, organization_id, email, organization_name,
 assigned_roles, effective_permissions FROM cti.v2_auth_self_access_dev()'''

class AccessProfile(BaseModel):
    user_id: int
    organization_id: int
    email: str
    organization_name: str
    assigned_roles: list[str]
    effective_permissions: list[str]


def read_access(conn, principal):
    rows = conn.execute(ACCESS_SQL).fetchall()
    if not rows:
        raise InvalidSession('Invalid session')
    if len(rows) != 1 or len(rows[0]) != 6:
        raise ValueError('Invalid profile result')
    uid, org, email, name, roles, permissions = rows[0]
    if (type(uid) is not int or type(org) is not int or
            (uid, org, email) != (principal.user_id, principal.organization_id, principal.email)):
        raise InvalidSession('Invalid session')
    if not isinstance(name, str) or not name.strip():
        raise ValueError('Invalid organization name')
    for values in (roles, permissions):
        if (not isinstance(values, list) or
                any(not isinstance(v, str) or not v.strip() for v in values) or
                len(set(values)) != len(values)):
            raise ValueError('Invalid access profile')
    return AccessProfile(user_id=uid, organization_id=org, email=email,
                         organization_name=name, assigned_roles=roles,
                         effective_permissions=permissions)


def create_app(*, verify=authenticate, validate=revalidate, store=None,
               connection=actor_connection):
    sessions = store if store is not None else SessionStore()
    app = create_stix_app(verify=verify, validate=validate, store=sessions,
                          connection=connection)
    app.title = TITLE
    app.version = '0.4.6'
    queries = ActorQueries(sessions, connection)
    bearer = HTTPBearer(auto_error=False)

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.get(ACCESS_PATH, tags=['Authentication'], response_model=AccessProfile)
    def access(token: str = Depends(token_of)):
        return queries.run(token, read_access)
    return app

app = create_app()
