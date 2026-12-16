"""Stage 9, actor-scoped source metadata. No queue or raw payload access."""
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.dashboard_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore
from api.source_metadata_contract_dev import validate_sources
TITLE='CTI actor-bound source metadata DEV 9'
PATH='/api/v1/data/sources'
RLS_SQL="SELECT row_security_active('cti.data_sources'::regclass), row_security_active('cti.collection_runs'::regclass), row_security_active('cti.raw_documents'::regclass)"
# Every CTE is actor-visible. No config, URLs, raw content, error details or service tables.
SQL='''WITH sources AS MATERIALIZED (
 SELECT id,name,source_type,enabled,fetch_interval_minutes,redistribution_allowed,created_at FROM cti.data_sources
), runs AS MATERIALIZED (
 SELECT r.id,r.source_id,s.name AS source_name,r.started_at,r.finished_at,r.status,r.fetched_count,r.processed_count
 FROM cti.collection_runs r JOIN sources s ON s.id=r.source_id
), documents AS MATERIALIZED (
 SELECT d.id,d.source_id,s.name AS source_name,r.id AS run_id,d.published_at,d.fetched_at
 FROM cti.raw_documents d JOIN sources s ON s.id=d.source_id
 LEFT JOIN runs r ON r.id=d.run_id AND r.source_id=d.source_id
), sp AS (
 SELECT s.*, (SELECT status FROM runs r WHERE r.source_id=s.id ORDER BY started_at DESC,id DESC LIMIT 1) AS last_status
 FROM sources s ORDER BY s.id LIMIT 100
), rp AS (SELECT * FROM runs ORDER BY started_at DESC,id DESC LIMIT 200),
 dp AS (SELECT * FROM documents ORDER BY fetched_at DESC,id DESC LIMIT 200)
SELECT jsonb_build_object('totals',jsonb_build_object(
 'sources',(SELECT count(*) FROM sources),'enabled',(SELECT count(*) FROM sources WHERE enabled),
 'runs',(SELECT count(*) FROM runs),'completed',(SELECT count(*) FROM runs WHERE status='completed'),
 'running',(SELECT count(*) FROM runs WHERE status='running'),'partial_failed',(SELECT count(*) FROM runs WHERE status IN ('partial','failed')),
 'documents',(SELECT count(*) FROM documents)),
 'sources',coalesce((SELECT jsonb_agg(to_jsonb(sp) ORDER BY id) FROM sp),'[]'::jsonb),
 'runs',coalesce((SELECT jsonb_agg(to_jsonb(rp) ORDER BY started_at DESC,id DESC) FROM rp),'[]'::jsonb),
 'documents',coalesce((SELECT jsonb_agg(to_jsonb(dp) ORDER BY fetched_at DESC,id DESC) FROM dp),'[]'::jsonb))'''

def read_sources(conn,principal):
    if conn.execute(RLS_SQL).fetchone()!=(True,True,True): raise RuntimeError('source_rls_required')
    row=conn.execute(SQL).fetchone()
    if row is None or len(row)!=1: raise ValueError('source result')
    return validate_sources(row[0])

def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.9.0'
    queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
    @app.get(PATH,tags=['Data management'])
    def sources(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        return queries.run(auth.credentials,read_sources)
    return app
app=create_app()
