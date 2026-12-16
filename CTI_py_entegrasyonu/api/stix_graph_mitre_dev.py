"""Stage 7: actor-bound one-hop relationships and ATT&CK matrix (dev only)."""
from fastapi import Depends, HTTPException, Path, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.auth_access_actor_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore

TITLE = 'CTI actor-bound graph and MITRE DEV 7'
GRAPH_PATH = '/api/v1/stix/graph/{version_id}'
MATRIX_PATH = '/api/v1/stix/mitre'
MAX_ID = 2**53-1
# One statement, same RLS snapshot for center, relationship and endpoint.
# Candidates filtered via JSONB containment; latest visible version of each
# candidate relationship selected before checking whether it still connects.
GRAPH_SQL = '''WITH center AS MATERIALIZED (
 SELECT version_id, stix_id, object_type, payload->>'name' AS name
 FROM cti.stix_object_versions WHERE version_id=%s
), candidates AS MATERIALIZED (
 SELECT DISTINCT r.stix_id FROM cti.stix_object_versions r CROSS JOIN center c
 WHERE r.object_type='relationship' AND
 (r.payload @> jsonb_build_object('source_ref',c.stix_id) OR
  r.payload @> jsonb_build_object('target_ref',c.stix_id))
), links AS MATERIALIZED (
 SELECT r.version_id,r.stix_id,r.payload FROM candidates k
 CROSS JOIN LATERAL (SELECT v.version_id,v.stix_id,v.payload FROM cti.stix_object_versions v
 WHERE v.stix_id=k.stix_id AND v.object_type='relationship'
 ORDER BY v.stix_modified DESC NULLS LAST,(v.payload->>'modified') COLLATE "C" DESC NULLS LAST,v.version_id DESC LIMIT 1) r
), neighbors AS (
 SELECT r.version_id,r.stix_id,r.payload->>'relationship_type' AS kind,
 r.payload->>'source_ref' AS source_ref,r.payload->>'target_ref' AS target_ref,
 n.version_id AS neighbor_version_id,n.stix_id AS neighbor_id,n.object_type AS neighbor_type,n.payload->>'name' AS neighbor_name
 FROM links r CROSS JOIN center c
 CROSS JOIN LATERAL (SELECT v.version_id,v.stix_id,v.object_type,v.payload FROM cti.stix_object_versions v
 WHERE v.stix_id=CASE WHEN r.payload->>'source_ref'=c.stix_id THEN r.payload->>'target_ref' ELSE r.payload->>'source_ref' END
 ORDER BY v.stix_modified DESC NULLS LAST,(v.payload->>'modified') COLLATE "C" DESC NULLS LAST,v.version_id DESC LIMIT 1) n
 WHERE (r.payload->>'source_ref'=c.stix_id OR r.payload->>'target_ref'=c.stix_id)
 AND nullif(r.payload->>'relationship_type','') IS NOT NULL
 AND r.payload->'revoked' IS DISTINCT FROM 'true'::jsonb
 AND r.payload->'x_mitre_deprecated' IS DISTINCT FROM 'true'::jsonb
 ORDER BY r.version_id DESC LIMIT %s
) SELECT (SELECT row_to_json(c) FROM center c),
 coalesce((SELECT jsonb_agg(to_jsonb(n) ORDER BY n.version_id DESC) FROM neighbors n),'[]'::jsonb)'''
MATRIX_SQL = '''SELECT version_id,stix_id,object_type,payload FROM (
 SELECT DISTINCT ON (stix_id) version_id,stix_id,object_type,payload
 FROM cti.stix_object_versions WHERE object_type IN ('x-mitre-matrix','x-mitre-tactic','attack-pattern')
 ORDER BY stix_id,stix_modified DESC NULLS LAST,(payload->>'modified') COLLATE "C" DESC NULLS LAST,version_id DESC
) v ORDER BY stix_id LIMIT 2501'''
CHAINS = {'enterprise-attack':'mitre-attack','mobile-attack':'mitre-mobile-attack','ics-attack':'mitre-ics-attack'}

def text(value):
    return value if isinstance(value,str) else ''

def array(value):
    return value if isinstance(value,list) else []

def node(vid,sid,typ,name):
    if type(vid) is not int or not 1<=vid<=MAX_ID or not text(sid) or not text(typ):
        raise ValueError('Invalid node')
    return dict(version_id=vid,stix_id=sid,object_type=typ,name=text(name) or sid)

def graph(conn,vid,limit):
    row=conn.execute(GRAPH_SQL,(vid,limit+1)).fetchone()
    if not row or len(row)!=2: raise ValueError('Invalid graph result')
    c,links=row
    if c is None:
        if links: raise ValueError('Invalid hidden center')
        return None
    center=node(c['version_id'],c['stix_id'],c['object_type'],c['name'])
    if center['version_id']!=vid or not isinstance(links,list) or len(links)>limit+1: raise ValueError('Invalid graph bounds')
    edges=[]; seen=set()
    for r in links:
        rid=r['version_id']; sid=r['stix_id']; kind=r['kind']; a=r['source_ref']; b=r['target_ref']
        n=node(r['neighbor_version_id'],r['neighbor_id'],r['neighbor_type'],r['neighbor_name'])
        if (type(rid) is not int or not 1<=rid<=MAX_ID or not text(sid) or sid in seen or not text(kind) or
            not ((a==center['stix_id'] and b==n['stix_id']) or (b==center['stix_id'] and a==n['stix_id']))): raise ValueError('Invalid link')
        seen.add(sid); edges.append(dict(version_id=rid,stix_id=sid,relationship_type=kind,source_ref=a,target_ref=b,neighbor=n))
    return dict(center=center,edges=edges[:limit],truncated=len(edges)>limit)

def matrix(conn):
    rows=conn.execute(MATRIX_SQL).fetchall()
    if len(rows)>2500: return dict(matrices=[],limit_exceeded=True)
    by_type={}; seen=set()
    for vid,sid,typ,p in rows:
        if not isinstance(p,dict) or p.get('id')!=sid or p.get('type')!=typ or sid in seen or typ not in ('x-mitre-matrix','x-mitre-tactic','attack-pattern'): raise ValueError('Invalid matrix row')
        seen.add(sid)
        if p.get('revoked') is True or p.get('x_mitre_deprecated') is True: continue
        by_type.setdefault(typ,{})[sid]=(node(vid,sid,typ,p.get('name')),p)
    matrices=[]
    for m,p in by_type.get('x-mitre-matrix',{}).values():
        domains=[d for d in array(p.get('x_mitre_domains')) if isinstance(d,str) and d in CHAINS]
        chains={CHAINS[d] for d in domains}
        tactics=[]
        for ref in dict.fromkeys(x for x in array(p.get('tactic_refs')) if isinstance(x,str)):
            entry=by_type.get('x-mitre-tactic',{}).get(ref)
            if not entry: continue
            t,tp=entry; short=text(tp.get('x_mitre_shortname')); techniques=[]
            for tech,pp in by_type.get('attack-pattern',{}).values():
                if short and any(isinstance(k,dict) and isinstance(k.get('kill_chain_name'),str) and k['kill_chain_name'] in chains and k.get('phase_name')==short for k in array(pp.get('kill_chain_phases'))):
                    ext=next((r['external_id'] for r in array(pp.get('external_references')) if isinstance(r,dict) and isinstance(r.get('source_name'),str) and r['source_name'] in chains and text(r.get('external_id'))),'')
                    techniques.append(dict(**tech,external_id=ext,subtechnique=pp.get('x_mitre_is_subtechnique') is True))
            tactics.append(dict(**t,shortname=short,techniques=sorted(techniques,key=lambda x:(x['external_id'],x['stix_id']))))
        matrices.append(dict(**m,domains=domains,tactics=tactics))
    return dict(matrices=matrices,limit_exceeded=False)

def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.7.0'; queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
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
