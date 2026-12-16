"""Stage 12: bounded tenant audit projection and live actor DB probe."""
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.iam_summary_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore, InvalidSession
from api.monitoring_contract_dev import validate_audit, health
TITLE='CTI actor-bound monitoring DEV 12'
AUDIT='/api/v1/monitoring/audit'; HEALTH='/api/v1/monitoring/health'
SQL='SELECT cti.audit_summary_dev()'
HEALTH_SQL="""SELECT cti.v2_actor_id(),p.organization_id,to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') FROM cti.v2_auth_self_profile_dev() p"""
def read_audit(conn,principal):
    row=conn.execute(SQL).fetchone()
    if row is None or len(row)!=1: raise ValueError('Invalid audit response')
    data=validate_audit(row[0],principal.organization_id)
    if data is not None:
        # Fresh statement permission check; not a full concurrent revocation guarantee.
        allowed=conn.execute("SELECT 'audit.read'=ANY(effective_permissions) FROM cti.v2_auth_self_access_dev()").fetchone()
        if allowed!=(True,):return None
    return data
def read_health(conn,principal):
    row=conn.execute(HEALTH_SQL).fetchone()
    if row is None or len(row)!=3 or row[:2]!=(principal.user_id,principal.organization_id): raise InvalidSession('Invalid identity')
    return health(principal.organization_id,row[2])
def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE;app.version='0.12.0'
    queries=ActorQueries(sessions,connection);bearer=HTTPBearer(auto_error=False)
    def token_of(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer':raise unauthorized()
        return auth.credentials
    @app.get(AUDIT,tags=['Monitoring'])
    def audit(token:str=Depends(token_of)):
        result=queries.run(token,read_audit)
        if result is None:raise HTTPException(status_code=403,detail='Audit access denied')
        return result
    @app.get(HEALTH,tags=['Monitoring'])
    def system_health(token:str=Depends(token_of)):
        return queries.run(token,read_health)
    return app
app=create_app()
