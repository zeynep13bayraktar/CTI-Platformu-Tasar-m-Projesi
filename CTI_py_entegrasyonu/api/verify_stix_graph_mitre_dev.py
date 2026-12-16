"""Stage 7 real loopback HTTP verification; no payloads or credentials printed."""
import getpass
import warnings
from api.verify_stix_combined_actor_dev import request
from api.verify_actor_http_dev import require
from api.stix_graph_mitre_dev import TITLE,GRAPH_PATH,MATRIX_PATH,CHAINS
LOGIN='/api/v1/auth/login'; LOGOUT='/api/v1/auth/logout'; DETAIL='/api/v1/stix/versions/'
USERS=((1,'demo@example.invalid',31796),(900000000441,'analyst@example.invalid',31796),(900000000442,'foreign@example.invalid',0))

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==10 and {GRAPH_PATH,MATRIX_PATH}<=set(spec['paths']),'wrong_stage_7_server')
    print('S700 PASS - graph and matrix API, ten routes')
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
            try: issued=call('POST',LOGIN,data={'email':email,'password':password})
            finally: del password
            tokens[uid]=issued['access_token']
            probe=get(uid,'/api/v1/dev/actor-check')
            require(probe['user_id']==uid and probe['rls_active'] is True,'actor_mismatch')
            if probe['visible_versions']!=n:
                print(f'Baseline mismatch: user={uid}; visible={probe["visible_versions"]}; expected={n}. Check MITRE approval and dataset.')
                raise RuntimeError('baseline_mismatch')
            print(f'S701 PASS - user={uid}; RLS active; visible={n}')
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
    print('STAGE 7 GRAPH AND MITRE LIVE API VERIFIED')

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
