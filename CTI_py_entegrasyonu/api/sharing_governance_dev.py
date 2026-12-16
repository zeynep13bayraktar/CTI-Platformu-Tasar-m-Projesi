"""Stage 10: read-only primary organization governance summary; no mutation or export."""
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.taxii_catalog_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore
from api.sharing_governance_contract_dev import validate_summary
TITLE='CTI actor-bound governance summary DEV 10'
PATH='/api/v1/data/sharing/summary'
SQL='SELECT cti.sharing_governance_summary_dev()'
def read_summary(conn,principal):
    row=conn.execute(SQL).fetchone()
    if row is None or len(row)!=1: raise ValueError('Invalid summary result')
    return validate_summary(row[0],principal.organization_id)
def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.10.1'
    queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
    @app.get(PATH,tags=['Sharing governance summary'])
    def summary(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        result=queries.run(auth.credentials,read_summary)
        if result is None: raise HTTPException(status_code=403,detail='Governance access denied')
        return result
    return app
app=create_app()
