"""Stage 8: actor-bound dashboard, single read-only SQL snapshot, UTC day windows."""
from datetime import date, timedelta
from fastapi import Depends, HTTPException, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from api.stix_graph_mitre_fast_dev import create_app as base_app
from api.actor_http_dev import ActorQueries
from api.actor_db_dev import actor_connection
from api.auth_http_hardened_dev import revalidate, unauthorized
from api.auth_verify_dev import authenticate
from api.auth_sessions_dev import SessionStore

TITLE = 'CTI actor-bound dashboard DEV 8'
PATH = '/api/v1/stix/dashboard'
PERIODS = (7, 14, 30)
RLS_SQL = "SELECT row_security_active('cti.stix_object_versions'::regclass)"
# No join to raw ingestion tables, no privileged connection, no cached totals.
SQL = '''WITH bounds AS MATERIALIZED (
 SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS end_day,
        statement_timestamp() AS as_of, %s::integer AS days
), visible AS MATERIALIZED (
 SELECT version_id, stix_id, object_type, ingested_at, CASE WHEN jsonb_typeof(payload->'name')='string' THEN payload->>'name' ELSE '' END AS name
 FROM cti.stix_object_versions
), period AS MATERIALIZED (
 SELECT v.* FROM visible v CROSS JOIN bounds b
 WHERE v.ingested_at >= ((b.end_day-b.days+1)::timestamp AT TIME ZONE 'UTC')
 AND v.ingested_at <= b.as_of
), daily AS (
 SELECT (ingested_at AT TIME ZONE 'UTC')::date AS day, count(*) AS count FROM period GROUP BY 1
), distribution AS (
 SELECT object_type, count(*) AS count FROM period GROUP BY 1
), recent AS (
 SELECT version_id,stix_id,object_type,coalesce(name,'') AS name,ingested_at
 FROM period ORDER BY ingested_at DESC,version_id DESC LIMIT 10
)
SELECT jsonb_build_object(
 'days',b.days,'start',(b.end_day-b.days+1)::text,'end',b.end_day::text,
 'as_of',b.as_of,'total_visible',(SELECT count(*) FROM visible),
 'period_versions',(SELECT count(*) FROM period),
 'period_objects',(SELECT count(DISTINCT stix_id) FROM period),
 'period_relationships',(SELECT count(*) FROM period WHERE object_type='relationship'),
 'activity',(SELECT jsonb_agg(jsonb_build_object('date', (b.end_day-b.days+1+g.n)::text,'count',coalesce(d.count,0)) ORDER BY g.n)
 FROM generate_series(0,b.days-1) AS g(n) LEFT JOIN daily d ON d.day=b.end_day-b.days+1+g.n),
 'distribution',coalesce((SELECT jsonb_agg(to_jsonb(d) ORDER BY d.object_type) FROM distribution d),'[]'::jsonb),
 'recent',coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.ingested_at DESC,r.version_id DESC) FROM recent r),'[]'::jsonb)
) FROM bounds b'''

def count(v):
    return type(v) is int and 0 <= v <= 2**53-1

def validate_dashboard(d, days):
    from datetime import datetime, timezone
    if not isinstance(d,dict) or d.get('days')!=days: raise ValueError('dashboard period')
    start=date.fromisoformat(d['start']); end=date.fromisoformat(d['end'])
    as_of=datetime.fromisoformat(d['as_of'])
    if as_of.utcoffset() is None or as_of.astimezone(timezone.utc).date()!=end or (end-start).days!=days-1: raise ValueError('dashboard dates')
    keys=('total_visible','period_versions','period_objects','period_relationships')
    if not all(count(d[k]) for k in keys): raise ValueError('dashboard counts')
    total,n,objects,rel=(d[k] for k in keys)
    if not (rel<=n<=total and objects<=n and bool(objects)==bool(n)): raise ValueError('dashboard totals')
    a=d['activity']; dist=d['distribution']; recent=d['recent']
    if not all(isinstance(x,list) for x in (a,dist,recent)) or len(a)!=days or len(recent)!=min(n,10): raise ValueError('dashboard shape')
    if any(x['date']!=(start+timedelta(days=i)).isoformat() or not count(x['count']) for i,x in enumerate(a)) or sum(x['count'] for x in a)!=n: raise ValueError('dashboard activity')
    types=set()
    for x in dist:
        t=x['object_type']
        if not isinstance(t,str) or not t or t in types or not count(x['count']) or not x['count']: raise ValueError('dashboard distribution')
        types.add(t)
    if sum(x['count'] for x in dist)!=n or sum(x['count'] for x in dist if x['object_type']=='relationship')!=rel: raise ValueError('dashboard distribution sums')
    seen=set(); previous=None
    for x in recent:
        vid=x['version_id']; stamp=datetime.fromisoformat(x['ingested_at'])
        if not count(vid) or not vid or vid in seen or stamp.utcoffset() is None or stamp>as_of or not start<=stamp.astimezone(timezone.utc).date()<=end: raise ValueError('dashboard recent')
        if x['object_type'] not in types or not isinstance(x['stix_id'],str) or not x['stix_id'].startswith(x['object_type']+'--') or not isinstance(x['name'],str): raise ValueError('dashboard recent identity')
        if previous is not None and (stamp,vid)>=previous: raise ValueError('dashboard recent order')
        previous=(stamp,vid);seen.add(vid)
    return d

def dashboard(conn,days):
    if days not in PERIODS: raise ValueError('invalid period')
    if conn.execute(RLS_SQL).fetchone()!=(True,): raise RuntimeError('dashboard_rls_required')
    row=conn.execute(SQL,(days,)).fetchone()
    if not row or len(row)!=1: raise ValueError('dashboard result')
    return validate_dashboard(row[0],days)

def create_app(*,verify=authenticate,validate=revalidate,store=None,connection=actor_connection):
    sessions=store if store is not None else SessionStore()
    app=base_app(verify=verify,validate=validate,store=sessions,connection=connection)
    app.title=TITLE; app.version='0.8.0'
    queries=ActorQueries(sessions,connection); bearer=HTTPBearer(auto_error=False)
    def token_of(auth:HTTPAuthorizationCredentials=Depends(bearer)):
        if auth is None or auth.scheme.lower()!='bearer': raise unauthorized()
        return auth.credentials
    @app.get(PATH,tags=['STIX'])
    def read_dashboard(days:int=Query(7,ge=7,le=30),token:str=Depends(token_of)):
        if days not in PERIODS: raise HTTPException(422,'Unsupported dashboard period')
        return queries.run(token,lambda conn,p:dashboard(conn,days))
    return app
app=create_app()
