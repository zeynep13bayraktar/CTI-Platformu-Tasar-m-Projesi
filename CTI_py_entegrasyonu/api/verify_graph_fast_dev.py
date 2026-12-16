"""Read-only Stage 7 performance acceptance; admin audit only, all graph reads actor-bound."""
import getpass
import time
import warnings
from api.verify_47_isolation_dev import connect,guard,environment_guard,SOURCE
from api.actor_db_dev import actor_connection
from api.auth_verify_dev import authenticate
from api.stix_graph_mitre_dev import node
from api.stix_graph_mitre_fast_dev import TITLE,GRAPH_SQL,RLS_SQL
from api.verify_actor_http_dev import require
from api.verify_stix_combined_actor_dev import request
from api.stix_graph_mitre_dev import GRAPH_PATH,MATRIX_PATH,CHAINS
from api.verify_stix_graph_mitre_dev import LOGIN,LOGOUT,DETAIL,USERS

CENTER=29407
ORDER=' ORDER BY stix_modified DESC NULLS LAST,(payload->>\'modified\') COLLATE "C" DESC NULLS LAST,version_id DESC LIMIT 1'
AUDIT_SQL='''SELECT count(*) FILTER (WHERE v.object_type='relationship'),count(*) FILTER (WHERE i.version_id IS NOT NULL),
 count(*) FILTER (WHERE i.version_id IS NULL OR v.version_id IS NULL OR v.object_type IS DISTINCT FROM 'relationship'
 OR i.source_ref IS DISTINCT FROM v.payload->>'source_ref' OR i.target_ref IS DISTINCT FROM v.payload->>'target_ref'
 OR i.relationship_type IS DISTINCT FROM v.payload->>'relationship_type')
 FROM (SELECT version_id,object_type,payload FROM cti.stix_object_versions WHERE object_type='relationship') v
 FULL JOIN cti.relationship_index i USING(version_id)'''

def audit():
    environment_guard()
    password=getpass.getpass('TEST PostgreSQL postgres password: ')
    try:
        with connect(SOURCE,password) as conn:
            with conn.transaction():
                conn.execute('SET TRANSACTION READ ONLY')
                guard(conn,SOURCE)
                require(conn.execute("SELECT current_setting('transaction_read_only')").fetchone()==('on',),'audit_not_read_only')
                gate=conn.execute('SELECT active, valid_until, active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()
                require(gate is not None and gate[2] is True,'mitre_gate_not_currently_valid')
                print(f'GATE PASS - valid_until={gate[1]}',flush=True)
                n,i,bad=conn.execute(AUDIT_SQL).fetchone()
                print(f'INDEX AUDIT - relationship_versions={n}; index_rows={i}; mismatches={bad}',flush=True)
                require(n>0 and n==i and bad==0,'relationship_index_incomplete_or_inconsistent')
    finally: del password
    print('OPT00 PASS - relationship index complete and payload-consistent; read only',flush=True)

def latest(conn,sid,relation=False):
    q='SELECT version_id,stix_id,object_type,payload FROM cti.stix_object_versions WHERE stix_id=%s'
    if relation:q+=" AND object_type='relationship'"
    return conn.execute(q+ORDER,(sid,)).fetchone()

def reference(conn,vid,limit):
    """Independent scalar reference, no privileged data access, idle source required."""
    require(conn.execute(RLS_SQL).fetchone()==(True,True),'reference_rls_required')
    c=conn.execute('SELECT version_id,stix_id,object_type,payload FROM cti.stix_object_versions WHERE version_id=%s',(vid,)).fetchone()
    if c is None:return None
    sid=c[1];center=node(c[0],sid,c[2],c[3].get('name'))
    ids=conn.execute('SELECT version_id FROM cti.relationship_index WHERE source_ref=%s UNION SELECT version_id FROM cti.relationship_index WHERE target_ref=%s',(sid,sid)).fetchall()
    require(len(ids)<=1000,'reference_fixture_too_large')
    candidates=set()
    for (rid,) in ids:
        r=conn.execute("SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s AND object_type='relationship' AND (payload @> jsonb_build_object('source_ref',%s::text) OR payload @> jsonb_build_object('target_ref',%s::text))",(rid,sid,sid)).fetchone()
        if r:candidates.add(r[0])
    edges=[];cache={}
    for rel in candidates:
        r=latest(conn,rel,True)
        if r is None:continue
        rid,rsid,typ,p=r;a=p.get('source_ref');b=p.get('target_ref');kind=p.get('relationship_type')
        if sid not in (a,b) or not isinstance(kind,str) or not kind or p.get('revoked') is True or p.get('x_mitre_deprecated') is True:continue
        neighbor=b if a==sid else a
        if not isinstance(neighbor,str):continue
        if neighbor not in cache:cache[neighbor]=latest(conn,neighbor)
        n=cache[neighbor]
        if n is None:continue
        edges.append(dict(version_id=rid,stix_id=rsid,relationship_type=kind,source_ref=a,target_ref=b,neighbor=node(n[0],n[1],n[2],n[3].get('name'))))
    edges.sort(key=lambda e:e['version_id'],reverse=True)
    return dict(center=center,edges=edges[:limit],truncated=len(edges)>limit)

def plan_scans(p):
    if not isinstance(p,dict):return []
    found=[]
    if p.get('Relation Name')=='stix_object_versions':found.append((p.get('Node Type'),p.get('Index Name','-')))
    for child in p.get('Plans',[]):found.extend(plan_scans(child))
    return found

def known_center_check(principal,token):
    require(principal.user_id==1 and principal.organization_id==1,'unexpected_demo_actor')
    with actor_connection(principal) as conn:
        started=time.monotonic();expected=reference(conn,CENTER,20)
        require(expected is not None and bool(expected['edges']),'known_center_or_edges_missing')
        print(f'OPT01 PASS - scalar reference; edges={len(expected["edges"])}; seconds={time.monotonic()-started:.2f}',flush=True)
        plan=conn.execute('EXPLAIN (FORMAT JSON, COSTS TRUE) '+GRAPH_SQL,(CENTER,21)).fetchone()[0][0]['Plan']
        print('OPT PLAN - version scans: '+', '.join(f'{kind}/{idx}' for kind,idx in plan_scans(plan)),flush=True)
    started=time.monotonic();status,g,cache=request('GET',f'/api/v1/stix/graph/{CENTER}?limit=20',token=token);elapsed=time.monotonic()-started
    print(f'OPT HTTP - center={CENTER}; status={status}; seconds={elapsed:.2f}',flush=True)
    require(status==200 and cache=='no-store' and g==expected,'optimized_graph_reference_mismatch_or_http_failure')
    require(elapsed<=10,'known_center_exceeds_10s_acceptance_target')
    print('OPT02 PASS - known center matches scalar reference; <=10s HTTP',flush=True)

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==10 and {GRAPH_PATH,MATRIX_PATH}<=set(spec['paths']),'wrong_stage_7_server')
    print('S700 PASS - optimized graph and matrix API, ten routes')
    audit()
    tokens={}
    def call(method,path,token=None,data=None,expected=200):
        status,body,cache=request(method,path,data=data,token=token)
        require(status==expected and cache=='no-store',f'http_{path.split("?")[0]}_expected_{expected}_got_{status}')
        return body
    def get(uid,path,expected=200): return call('GET',path,tokens[uid],expected=expected)
    def graph(uid,vid,limit=20,expected=200): return get(uid,f'/api/v1/stix/graph/{vid}?limit={limit}',expected)
    a,b,c=[r[0] for r in USERS]
    try:
        for uid,email,n in USERS:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                principal=authenticate(email,password) if uid==a else None
                issued=call('POST',LOGIN,data={'email':email,'password':password})
            finally: del password
            tokens[uid]=issued['access_token']
            probe=get(uid,'/api/v1/dev/actor-check')
            require(probe['user_id']==uid and probe['rls_active'] is True,'actor_mismatch')
            if probe['visible_versions']!=n:
                print(f'Baseline mismatch: user={uid}; visible={probe["visible_versions"]}; expected={n}. Check MITRE approval and dataset.')
                raise RuntimeError('baseline_mismatch')
            print(f'S701 PASS - user={uid}; RLS active; visible={n}')
            if uid==a: known_center_check(principal,tokens[uid])
        m=get(a,MATRIX_PATH);require(not m['limit_exceeded'] and m['matrices'],'matrix_empty_or_limit')
        require(m==get(b,MATRIX_PATH),'same_org_matrix_mismatch')
        require(get(c,MATRIX_PATH)=={'matrices':[],'limit_exceeded':False},'foreign_matrix_leak')
        domains=set(); sample=None
        for mat in m['matrices']:
            p=get(a,DETAIL+str(mat['version_id']))['payload']
            require(p['id']==mat['stix_id'] and p['type']=='x-mitre-matrix','matrix_detail_mismatch')
            refs=p.get('tactic_refs',[]);require(all(t['stix_id'] in refs for t in mat['tactics']),'matrix_tactic_ref_mismatch')
            for d in mat['domains']:
                if any(t['techniques'] for t in mat['tactics']): domains.add(d)
            for t in mat['tactics']:
                if t['techniques']:
                    tech=t['techniques'][0]
                    tp=get(a,DETAIL+str(t['version_id']))['payload'];ap=get(a,DETAIL+str(tech['version_id']))['payload']
                    require(tp['id']==t['stix_id'] and tp.get('x_mitre_shortname')==t['shortname'] and ap['id']==tech['stix_id'],'matrix_detail_mismatch')
                    require(any(k.get('phase_name')==t['shortname'] and k.get('kill_chain_name') in {CHAINS[d] for d in mat['domains']} for k in ap.get('kill_chain_phases',[])),'technique_phase_mismatch')
                    sample=tech if sample is None else sample
                    break
        require(set(CHAINS)<=domains and sample is not None,'expected_mitre_domains_or_techniques_missing')
        print('S702 PASS - visible matrix, three domains, real tactic/technique payload consistency, foreign empty')
        # Choose a center dynamically; try a known visible technique then several groups.
        candidates=[sample]+get(a,'/api/v1/stix/search?object_type=intrusion-set&limit=8')['items']
        g=None
        for obj in candidates:
            result=graph(a,obj['version_id'])
            if result['edges']: g=result;break
        require(g is not None,'no_connected_visible_fixture')
        vid=g['center']['version_id'];require(g==graph(b,vid),'same_org_graph_mismatch')
        require(graph(a,vid,1)['edges']==g['edges'][:1],'graph_limit_mismatch')
        for edge in g['edges'][:3]:
            r=get(a,DETAIL+str(edge['version_id']))['payload'];n=get(a,DETAIL+str(edge['neighbor']['version_id']))['payload']
            require(r['id']==edge['stix_id'] and r['type']=='relationship' and r['source_ref']==edge['source_ref'] and r['target_ref']==edge['target_ref'] and r['relationship_type']==edge['relationship_type'] and n['id']==edge['neighbor']['stix_id'],'edge_payload_mismatch')
        print('S703 PASS - graph nonempty, limit, directed edges and endpoint/detail consistency')
        hidden=graph(c,vid,expected=404);missing=graph(c,2**53-1,expected=404)
        require(hidden==missing,'hidden_center_existence_leak')
        for k in (4,5,6): require(graph(a,k,expected=404)==hidden,'policyless_center_leak')
        for t in (None,'invalid','x'*43):
            for path in (MATRIX_PATH,f'/api/v1/stix/graph/{vid}'): call('GET',path,t,expected=401)
        require(graph(a,vid)==g and get(c,MATRIX_PATH+'?user_id=1&organization_id=1')['matrices']==[],'actor_override_or_isolation')
        print('S704 PASS - hidden/absent center same 404, restricted IDs, foreign isolation, invalid tokens')
        call('POST',LOGOUT,tokens[a]);get(a,MATRIX_PATH,401);graph(a,vid,expected=401);require(graph(b,vid)==g,'logout_isolation')
        for uid in (b,c): call('POST',LOGOUT,tokens[uid]);get(uid,MATRIX_PATH,401)
        print('S705 PASS - logout isolation and sessions revoked')
    finally:
        for t in tokens.values():
            try:request('POST',LOGOUT,token=t)
            except Exception:pass
    print('STAGE 7 OPTIMIZED GRAPH AND MITRE VERIFIED - READ ONLY')

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        # Only controlled diagnostic labels and HTTP status codes, never driver details.
        message=str(exc) if type(exc) is RuntimeError and (str(exc).startswith(('http_','wrong_','unexpected_','known_','optimized_','reference_','audit_','mitre_','relationship_','matrix_','same_org_','foreign_','graph_','edge_','hidden_','policyless_','actor_','baseline_','logout_','no_connected_','expected_','technique_'))) else ''
        print('FAIL:',type(exc).__name__,message,flush=True)
        raise SystemExit(1) from None
