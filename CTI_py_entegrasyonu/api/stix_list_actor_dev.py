"""4.5.C: actor-bound STIX version metadata listing, loopback development only."""
from datetime import datetime
from fastapi import Depends, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from api.actor_http_dev import create_app as create_actor_app, ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore

TITLE = 'CTI actor-bound STIX list DEV 4.5.C'
LIST_PATH = '/api/v1/stix/versions'
LIST_SQL = '''SELECT version_id, stix_id, ingested_at
FROM cti.list_tenant_stix_versions(%s, %s)
ORDER BY CASE WHEN %s THEN ingested_at END ASC NULLS LAST,
         CASE WHEN %s THEN version_id END ASC NULLS LAST,
         CASE WHEN NOT %s THEN ingested_at END DESC NULLS LAST,
         CASE WHEN NOT %s THEN version_id END DESC NULLS LAST'''


class StixVersion(BaseModel):
    version_id: int
    stix_id: str
    ingested_at: datetime


class StixListResponse(BaseModel):
    count: int
    limit: int
    oldest_first: bool
    items: list[StixVersion]


def list_versions(conn, oldest_first, limit):
    rows = conn.execute(LIST_SQL, (oldest_first, limit, oldest_first,
                                  oldest_first, oldest_first, oldest_first)).fetchall()
    if len(rows) > limit:
        raise ValueError('Invalid list size')
    items = []
    seen = set()
    for vid, sid, ingested in rows:
        if (type(vid) is not int or vid <= 0 or vid in seen or
                not isinstance(sid, str) or not sid or
                not isinstance(ingested, datetime) or ingested.utcoffset() is None):
            raise ValueError('Invalid list row')
        seen.add(vid)
        items.append(StixVersion(version_id=vid, stix_id=sid, ingested_at=ingested))
    return StixListResponse(count=len(items), limit=limit,
                            oldest_first=oldest_first, items=items)


def create_app(*, verify=authenticate, validate=revalidate, store=None,
               connection=actor_connection):
    sessions = store if store is not None else SessionStore()
    app = create_actor_app(verify=verify, validate=validate, store=sessions,
                           connection=connection)
    app.title = TITLE
    queries = ActorQueries(sessions, connection)
    bearer = HTTPBearer(auto_error=False)

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.get(LIST_PATH, tags=['STIX'], response_model=StixListResponse)
    def versions(limit: int = Query(default=50, ge=1, le=100),
                 oldest_first: bool = False, token: str = Depends(token_of)):
        return queries.run(token, lambda conn, principal: list_versions(conn, oldest_first, limit))

    return app


app = create_app()
