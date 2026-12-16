"""4.5.D: actor-bound STIX version details; loopback development only."""
from datetime import datetime
from fastapi import Depends, HTTPException, Path
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from api.stix_list_actor_dev import create_app as create_list_app, LIST_PATH
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore

TITLE = 'CTI actor-bound STIX detail DEV 4.5.D'
DETAIL_PATH = LIST_PATH + '/{version_id}'
MAX_ID = 9223372036854775807
DETAIL_SQL = '''SELECT version_id, stix_id, object_type, ingested_at, payload
FROM cti.stix_object_versions WHERE version_id = %s'''

class StixDetailResponse(BaseModel):
    version_id: int
    stix_id: str
    object_type: str
    ingested_at: datetime
    payload: dict


def get_version(conn, version_id):
    row = conn.execute(DETAIL_SQL, (version_id,)).fetchone()
    if row is None:
        return None
    vid, sid, typ, ingested, payload = row
    if (type(vid) is not int or vid != version_id or
            not isinstance(sid, str) or not sid or
            not isinstance(typ, str) or not typ or
            not isinstance(ingested, datetime) or ingested.utcoffset() is None or
            not isinstance(payload, dict) or payload.get('id') != sid or
            payload.get('type') != typ):
        raise ValueError('Invalid detail row')
    return StixDetailResponse(version_id=vid, stix_id=sid, object_type=typ,
                              ingested_at=ingested, payload=payload)


def create_app(*, verify=authenticate, validate=revalidate, store=None,
               connection=actor_connection):
    sessions = store if store is not None else SessionStore()
    app = create_list_app(verify=verify, validate=validate, store=sessions,
                          connection=connection)
    app.title = TITLE
    queries = ActorQueries(sessions, connection)
    bearer = HTTPBearer(auto_error=False)

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.get(DETAIL_PATH, tags=['STIX'], response_model=StixDetailResponse)
    def detail(version_id: int = Path(ge=1, le=MAX_ID), token: str = Depends(token_of)):
        result = queries.run(token, lambda conn, principal: get_version(conn, version_id))
        # Return 404 only AFTER connection final check and token revalidation.
        # RLS-hidden and absent versions intentionally have identical responses.
        if result is None:
            raise HTTPException(404, 'STIX version not found')
        return result

    return app

app = create_app()
