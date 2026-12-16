"""Stage 7 performance candidate: same actor/RLS, indexed relationship and neighbor keys.
Keep the original module for diagnostics. No SQL migration, privileged data reads or caches.
"""
from fastapi import Depends, HTTPException, Path, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.auth_access_actor_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore
from api.stix_graph_mitre_dev import GRAPH_SQL as ORIGINAL_SQL, graph as original_graph, matrix, GRAPH_PATH, MATRIX_PATH, MAX_ID

TITLE = 'CTI actor-bound graph and MITRE DEV 7 indexed keys'
RLS_SQL = "SELECT row_security_active('cti.relationship_index'::regclass), row_security_active('cti.stix_object_versions'::regclass)"
# Every data read remains under the authenticated user's RLS. Materialize plain
# text keys before the lateral lookup, to avoid a JSON CASE in its index condition.
# Do not limit candidates before verifying latest visible versions and endpoints.
GRAPH_SQL = '''WITH center AS MATERIALIZED (
 SELECT version_id, stix_id, object_type, payload->>'name' AS name
 FROM cti.stix_object_versions WHERE version_id=%s
), candidate_ids AS MATERIALIZED (
 SELECT i.version_id FROM center c CROSS JOIN LATERAL (
  SELECT version_id FROM cti.relationship_index WHERE source_ref=c.stix_id OFFSET 0
 ) i
 UNION
 SELECT i.version_id FROM center c CROSS JOIN LATERAL (
  SELECT version_id FROM cti.relationship_index WHERE target_ref=c.stix_id OFFSET 0
 ) i
), candidates AS MATERIALIZED (
 SELECT DISTINCT r.stix_id FROM center c JOIN candidate_ids i ON true
 CROSS JOIN LATERAL (
  SELECT v.stix_id,v.payload FROM cti.stix_object_versions v
  WHERE v.version_id=i.version_id AND v.object_type='relationship' OFFSET 0
 ) r
 WHERE (r.payload @> jsonb_build_object('source_ref',c.stix_id) OR
        r.payload @> jsonb_build_object('target_ref',c.stix_id))
), links AS MATERIALIZED (
 SELECT r.version_id,r.stix_id,r.payload FROM candidates k
 CROSS JOIN LATERAL (SELECT v.version_id,v.stix_id,v.payload FROM cti.stix_object_versions v
 WHERE v.stix_id=k.stix_id AND v.object_type='relationship'
 ORDER BY v.stix_modified DESC NULLS LAST,(v.payload->>'modified') COLLATE "C" DESC NULLS LAST,v.version_id DESC LIMIT 1) r
), eligible_links AS MATERIALIZED (
 SELECT r.version_id,r.stix_id,r.payload->>'relationship_type' AS kind,
 r.payload->>'source_ref' AS source_ref,r.payload->>'target_ref' AS target_ref,
 CASE WHEN r.payload->>'source_ref'=c.stix_id THEN r.payload->>'target_ref' ELSE r.payload->>'source_ref' END AS neighbor_key
 FROM links r CROSS JOIN center c
 WHERE (r.payload->>'source_ref'=c.stix_id OR r.payload->>'target_ref'=c.stix_id)
 AND nullif(r.payload->>'relationship_type','') IS NOT NULL
 AND r.payload->'revoked' IS DISTINCT FROM 'true'::jsonb
 AND r.payload->'x_mitre_deprecated' IS DISTINCT FROM 'true'::jsonb
), neighbor_keys AS MATERIALIZED (
 SELECT DISTINCT neighbor_key FROM eligible_links WHERE neighbor_key IS NOT NULL
), resolved_neighbors AS MATERIALIZED (
 SELECT n.version_id,n.stix_id,n.object_type,n.name FROM neighbor_keys k
 CROSS JOIN LATERAL (
  SELECT v.version_id,v.stix_id,v.object_type,v.payload->>'name' AS name
  FROM cti.stix_object_versions v WHERE v.stix_id=k.neighbor_key
  ORDER BY v.stix_modified DESC NULLS LAST,(v.payload->>'modified') COLLATE "C" DESC NULLS LAST,v.version_id DESC LIMIT 1 OFFSET 0
 ) n
), neighbors AS (
 SELECT r.version_id,r.stix_id,r.kind,r.source_ref,r.target_ref,
 n.version_id AS neighbor_version_id,n.stix_id AS neighbor_id,n.object_type AS neighbor_type,n.name AS neighbor_name
 FROM eligible_links r JOIN resolved_neighbors n ON n.stix_id=r.neighbor_key
 ORDER BY r.version_id DESC LIMIT %s
) SELECT (SELECT row_to_json(c) FROM center c),
 coalesce((SELECT jsonb_agg(to_jsonb(n) ORDER BY n.version_id DESC) FROM neighbors n),'[]'::jsonb)'''

class _GraphConnection:
    """Reuse the unchanged output validator, substitute exactly one trusted SQL."""
    def __init__(self, conn): self.conn=conn
    def execute(self, sql, params):
        if sql != ORIGINAL_SQL: raise RuntimeError('unexpected_graph_sql')
        return self.conn.execute(GRAPH_SQL,params)

def graph(conn,vid,limit):
    if conn.execute(RLS_SQL).fetchone() != (True,True):
        raise RuntimeError('graph_rls_required')
    return original_graph(_GraphConnection(conn),vid,limit)

def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE;app.version='0.7.1';queries=ActorQueries(sessions,connection);bearer=HTTPBearer(auto_error=False)
    def token_of(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        return auth.credentials
    @app.get(GRAPH_PATH,tags=['STIX'])
    def read_graph(version_id:int=Path(ge=1,le=MAX_ID),limit:int=Query(20,ge=1,le=30),token:str=Depends(token_of)):
        result=queries.run(token,lambda conn,p:graph(conn,version_id,limit))
        if result is None: raise HTTPException(404,'STIX version not found')
        return result
    @app.get(MATRIX_PATH,tags=['STIX'])
    def read_matrix(token:str=Depends(token_of)):
        return queries.run(token,lambda conn,p:matrix(conn))
    return app
app=create_app()
