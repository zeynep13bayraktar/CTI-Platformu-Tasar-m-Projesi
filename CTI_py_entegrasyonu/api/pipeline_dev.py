"""Stage 9 DEV: read the installed no-argument aggregate as the real actor."""
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.source_metadata_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore
from api.pipeline_contract_dev import validate_pipeline
TITLE='CTI actor-bound pipeline DEV 9'
PATH='/api/v1/data/pipeline'

def read_pipeline(conn,principal):
    row=conn.execute('SELECT cti.pipeline_summary_dev()').fetchone()
    if row is None or len(row)!=1: raise ValueError('pipeline result')
    return validate_pipeline(row[0])

def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.9.1'
    queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
    @app.get(PATH,tags=['Data management'])
    def pipeline(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        result=queries.run(auth.credentials,read_pipeline)
        # ActorQueries translates exceptions into 503; map SQL NULL outside it.
        if result is None: raise HTTPException(status_code=403,detail='Pipeline access denied')
        return result
    return app
app=create_app()
