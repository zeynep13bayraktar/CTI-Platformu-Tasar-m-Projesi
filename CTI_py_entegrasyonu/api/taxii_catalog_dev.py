"""Internal DEV collection catalog only, not a TAXII protocol service."""
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.pipeline_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore
from api.taxii_catalog_contract_dev import validate_catalog
TITLE='CTI actor-bound TAXII catalog DEV 10'
PATH='/api/v1/data/taxii/catalog'
RLS_SQL="SELECT row_security_active('cti.taxii_collections'::regclass),row_security_active('cti.taxii_collection_objects'::regclass),row_security_active('cti.stix_object_versions'::regclass)"
# All source relations run as the actor. RLS and explicit joins protect both ends.
SQL='''WITH c AS MATERIALIZED (
 SELECT id,title,owner_organization_id,created_at FROM cti.taxii_collections WHERE enabled
), m AS MATERIALIZED (
 SELECT a.id,a.collection_id,c.title AS collection_title,a.version_id,v.stix_id,v.object_type,a.date_added
 FROM cti.taxii_collection_objects a JOIN c ON c.id=a.collection_id
 JOIN cti.stix_object_versions v ON v.version_id=a.version_id WHERE a.removed_at IS NULL
), cp AS (SELECT c.*,(SELECT count(*) FROM m WHERE m.collection_id=c.id) AS visible_memberships FROM c ORDER BY id LIMIT 100),
 mp AS (SELECT * FROM m ORDER BY date_added DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object('collections',(SELECT count(*) FROM c),'memberships',(SELECT count(*) FROM m)),
 'collections',coalesce((SELECT jsonb_agg(to_jsonb(cp) ORDER BY id) FROM cp),'[]'::jsonb),
 'memberships',coalesce((SELECT jsonb_agg(to_jsonb(mp) ORDER BY date_added DESC,id DESC) FROM mp),'[]'::jsonb))'''
def read_catalog(conn,principal):
    if conn.execute(RLS_SQL).fetchone()!=(True,True,True): raise RuntimeError('catalog_rls_required')
    row=conn.execute(SQL).fetchone()
    if row is None or len(row)!=1: raise ValueError('catalog result')
    return validate_catalog(row[0])
def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.10.0'
    queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
    @app.get(PATH,tags=['Internal collection catalog'])
    def catalog(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        return queries.run(auth.credentials,read_catalog)
    return app
app=create_app()
