"""Stage 7 read-only plan and phase diagnostics, no API changes."""
import getpass
import warnings
from api.auth_verify_dev import authenticate
from api.stix_graph_mitre_dev import GRAPH_SQL, graph, matrix, MAX_ID
from api.diagnose_graph_dev import measure, indexed_sql, OLD

# Separate index branches, materialize IDs before the expensive join;
# lateral OFFSET 0 prevents flattening of the per-version lookup.
REPLACEMENT = ''' SELECT DISTINCT r.stix_id FROM center c
 JOIN candidate_ids i ON true
 CROSS JOIN LATERAL (
  SELECT v.stix_id,v.payload FROM cti.stix_object_versions v
  WHERE v.version_id=i.version_id AND v.object_type='relationship'
  OFFSET 0
 ) r
 WHERE (r.payload @> jsonb_build_object('source_ref',c.stix_id) OR
        r.payload @> jsonb_build_object('target_ref',c.stix_id))'''
IDS = '''candidate_ids AS MATERIALIZED (
 SELECT i.version_id FROM center c CROSS JOIN LATERAL (
  SELECT version_id FROM cti.relationship_index WHERE source_ref=c.stix_id OFFSET 0
 ) i
 UNION
 SELECT i.version_id FROM center c CROSS JOIN LATERAL (
  SELECT version_id FROM cti.relationship_index WHERE target_ref=c.stix_id OFFSET 0
 ) i
), '''

def split_sql(sql):
    if sql.count(OLD)!=1 or sql.count('candidates AS MATERIALIZED (')!=1:
        raise RuntimeError('unexpected_graph_sql_version')
    return sql.replace('candidates AS MATERIALIZED (',IDS+'candidates AS MATERIALIZED (',1).replace(OLD,REPLACEMENT,1)

class CandidateConnection:
    def __init__(self,conn): self.conn=conn
    def execute(self,sql,params):
        if sql!=GRAPH_SQL: raise RuntimeError('unexpected_query')
        return self.conn.execute(split_sql(sql),params)

def plan_lines(node,depth=0):
    # Only structural plan fields, never Filter/Index Cond or payload values.
    fields=('Node Type','Parent Relationship','Subplan Name','Relation Name','Index Name','Join Type','Plan Rows','Total Cost')
    yield '  '*depth+'; '.join(f'{k}={node[k]}' for k in fields if k in node)
    for child in node.get('Plans',[]): yield from plan_lines(child,depth+1)

def explain(conn,sql,params):
    result=conn.execute('EXPLAIN (FORMAT JSON, COSTS TRUE) '+sql,params).fetchone()[0]
    return list(plan_lines(result[0]['Plan']))

def run():
    warnings.simplefilter('error',getpass.GetPassWarning)
    password=getpass.getpass('APPLICATION password for demo@example.invalid: ')
    try: p=authenticate('demo@example.invalid',password)
    finally: del password
    if (p.user_id,p.organization_id,p.db_role)!=(1,1,'cti_api_demo_login'): raise RuntimeError('unexpected_demo_principal')
    raw=input('Center version_id (Enter = 29407): ').strip() or '29407'
    if not raw.isascii() or not raw.isdecimal() or len(raw)>16 or not 1<=int(raw)<=MAX_ID: raise RuntimeError('invalid_version_id')
    vid=int(raw)
    ok,row=measure(p,'P00',lambda c:c.execute('''SELECT current_database(),current_setting('port'),cti.v2_actor_id(),row_security_active('cti.stix_object_versions'::regclass),row_security_active('cti.relationship_index'::regclass),current_setting('statement_timeout'),current_setting('lock_timeout'),current_setting('transaction_read_only'),(SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s)''',(vid,)).fetchone())
    if not ok or row[:8]!=('cti_api_dev','55432',1,True,True,'30s','3s','on') or not row[8]: raise RuntimeError('guard_or_center_not_visible_check_gate')
    sid=row[8];print(f'P00 ENV - center={vid}; actor=1; both RLS active; 30s timeout',flush=True)
    sql=split_sql(GRAPH_SQL)
    for label,q in [('ORIGINAL_PLAN',GRAPH_SQL),('INDEXED_PLAN',indexed_sql(GRAPH_SQL)),('SPLIT_PLAN',sql)]:
        ok,lines=measure(p,label,lambda c:explain(c,q,(vid,21)))
        if ok:
            for line in lines: print(line)
    # Each probe runs independently; later probes still run if a statement times out.
    for col in ('source_ref','target_ref'):
        ok,r=measure(p,'P01_'+col,lambda c:c.execute(f'SELECT count(*) FROM cti.relationship_index WHERE {col}=%s',(sid,)).fetchone())
        if ok: print(f'P01 {col} visible_rows={r[0]}')
    # Use the exact split CTE definitions to isolate phases; no early LIMIT on candidate rows.
    before_candidates=sql.split('), candidates AS MATERIALIZED (',1)[0]+')'
    before_links=sql.split('), links AS MATERIALIZED (',1)[0]+')'
    before_neighbors=sql.split('), neighbors AS (',1)[0]+')'
    for label,query in [('P02_IDS',before_candidates+' SELECT count(*) FROM candidate_ids'),('P03_CANDIDATES',before_links+' SELECT count(*) FROM candidates'),('P04_LATEST_LINKS',before_neighbors+' SELECT count(*) FROM links')]:
        ok,r=measure(p,label,lambda c:c.execute(query,(vid,)).fetchone())
        if ok: print(f'{label} visible_rows={r[0]}')
    ok,g=measure(p,'P05_SPLIT_GRAPH',lambda c:graph(CandidateConnection(c),vid,20))
    if ok: print(f'P05 RESULT - center_visible={g is not None}; edges={len(g["edges"]) if g else 0}; truncated={g["truncated"] if g else False}')
    ok,m=measure(p,'P06_MATRIX',matrix)
    if ok: print(f'P06 RESULT - matrices={len(m["matrices"])}; limit_exceeded={m["limit_exceeded"]}')
    print('STAGE 7 PLAN AND PHASE DIAGNOSTICS COMPLETE - READ ONLY; NOT AN ACCEPTANCE TEST')

if __name__=='__main__':
    try: run()
    except (Exception,KeyboardInterrupt) as exc:
        known={'unexpected_demo_principal','invalid_version_id','guard_or_center_not_visible_check_gate','unexpected_graph_sql_version','unexpected_query'}
        print('DIAGNOSTIC STOP:',type(exc).__name__,str(exc) if type(exc) is RuntimeError and str(exc) in known else '')
        raise SystemExit(1) from None
