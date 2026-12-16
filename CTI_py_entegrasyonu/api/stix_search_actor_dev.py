"""4.5.E: actor-bound STIX search; loopback development only."""
from datetime import datetime
from fastapi import Depends, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from api.stix_detail_actor_dev import create_app as create_detail_app, MAX_ID
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore

TITLE = 'CTI actor-bound STIX search DEV 4.5.E'
SEARCH_PATH = '/api/v1/stix/search'
SEARCH_SQL = '''SELECT version_id, stix_id, object_type, payload->>'name', ingested_at
FROM cti.stix_object_versions
WHERE (%s = '' OR object_type = %s)
AND (%s = '' OR strpos(lower(stix_id), lower(%s)) > 0
     OR strpos(lower(coalesce(payload->>'name', '')), lower(%s)) > 0)
ORDER BY ingested_at DESC, version_id DESC LIMIT %s'''

class StixSearchItem(BaseModel):
    version_id: int
    stix_id: str
    object_type: str
    name: str | None
    ingested_at: datetime

class StixSearchResponse(BaseModel):
    count: int
    items: list[StixSearchItem]


def search_versions(conn, q, object_type, limit):
    rows = conn.execute(SEARCH_SQL, (object_type, object_type, q, q, q, limit)).fetchall()
    if len(rows) > limit:
        raise ValueError('Invalid search size')
    seen = set()
    items = []
    previous = None
    for vid, sid, typ, name, ingested in rows:
        if (type(vid) is not int or not 1 <= vid <= MAX_ID or vid in seen
                or not isinstance(sid, str) or not sid
                or not isinstance(typ, str) or not typ
                or (object_type and typ != object_type)
                or (name is not None and not isinstance(name, str))
                or not isinstance(ingested, datetime) or ingested.utcoffset() is None):
            raise ValueError('Invalid search row')
        key = (ingested, vid)
        if previous is not None and key > previous:
            raise ValueError('Invalid search ordering')
        previous = key
        seen.add(vid)
        items.append(StixSearchItem(version_id=vid, stix_id=sid, object_type=typ,
                                    name=name, ingested_at=ingested))
    return StixSearchResponse(count=len(items), items=items)


def create_app(*, verify=authenticate, validate=revalidate, store=None,
               connection=actor_connection):
    sessions = store if store is not None else SessionStore()
    app = create_detail_app(verify=verify, validate=validate, store=sessions,
                            connection=connection)
    app.title = TITLE
    queries = ActorQueries(sessions, connection)
    bearer = HTTPBearer(auto_error=False)

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.get(SEARCH_PATH, tags=['STIX'], response_model=StixSearchResponse)
    def search(q: str = Query(default='', max_length=200),
               object_type: str = Query(default='', max_length=100),
               limit: int = Query(default=50, ge=1, le=100),
               token: str = Depends(token_of)):
        return queries.run(token, lambda conn, principal: search_versions(conn, q, object_type, limit))
    return app

app = create_app()
