"""4.5.E live loopback HTTP verification; no passwords, tokens or payloads printed."""
from datetime import datetime
import getpass
import warnings
from urllib.parse import urlencode
from api.verify_actor_http_dev import request, require
from api.stix_search_actor_dev import TITLE, SEARCH_PATH
from api.stix_detail_actor_dev import DETAIL_PATH
from api.stix_list_actor_dev import LIST_PATH
from api.actor_http_dev import PROBE_PATH


def select_named_fixture(search, uid, initial_rows):
    """Find a named visible fixture without depending on global ingestion order."""
    def pick(rows):
        return next((r for r in rows if r['name'] and r['name'].isascii()
                     and len(r['name']) <= 200
                     and any(ch.isalpha() for ch in r['name'])), None)

    named = pick(initial_rows)
    if named is not None:
        return named
    for typ in ('attack-pattern', 'malware', 'tool', 'intrusion-set',
                'campaign', 'course-of-action', 'identity', 'x-mitre-tactic',
                'x-mitre-data-source', 'x-mitre-data-component', 'x-mitre-asset',
                'x-mitre-analytic', 'x-mitre-detection-strategy'):
        named = pick(search(uid, object_type=typ, limit=100))
        if named is not None:
            return named
    raise RuntimeError('no_ascii_named_fixture_in_visible_type_samples')


def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and set(spec['paths'])=={
        '/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout',PROBE_PATH,LIST_PATH,DETAIL_PATH,SEARCH_PATH},'wrong_test_server')
    print('E00 PASS - isolated actor-bound STIX search server')
    users=((1,'demo@example.invalid',31796),(900000000441,'analyst@example.invalid',31796),
           (900000000442,'foreign@example.invalid',0))
    a,b,c=(x[0] for x in users); tokens={}
    def search(uid, expected=200, **params):
        path=SEARCH_PATH+('?' + urlencode(params) if params else '')
        status,body,cache=request('GET',path,token=tokens[uid])
        require(status==expected and cache=='no-store',f'search_http_{uid}_{status}')
        if expected==200:
            require(set(body)=={'count','items'} and isinstance(body['items'],list) and body['count']==len(body['items'])<=int(params.get('limit',50)),'search_contract')
            prev=None; seen=set()
            for r in body['items']:
                require(set(r)=={'version_id','stix_id','object_type','name','ingested_at'} and type(r['version_id']) is int and r['version_id']>0 and r['version_id'] not in seen and isinstance(r['stix_id'],str) and isinstance(r['object_type'],str) and (r['name'] is None or isinstance(r['name'],str)),'search_row')
                dt=datetime.fromisoformat(r['ingested_at'].replace('Z','+00:00'))
                require(dt.utcoffset() is not None,'timestamp_missing_zone')
                key=(dt,r['version_id']); require(prev is None or key<=prev,'search_order'); prev=key; seen.add(r['version_id'])
                require(not params.get('object_type') or r['object_type']==params['object_type'],'type_filter')
                q=params.get('q','').lower()
                require(not q or q in r['stix_id'].lower() or q in (r['name'] or '').lower(),'text_filter')
            return body['items']
        return None
    try:
        for uid,email,n in users:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try: status,body,cache=request('POST','/api/v1/auth/login',{'email':email,'password':password})
            finally: del password
            require(status==200 and cache=='no-store',f'login_failed_{uid}_{status}')
            tokens[uid]=body['access_token']
            status,probe,_=request('GET',PROBE_PATH,token=tokens[uid])
            require(status==200 and probe.get('user_id')==uid and probe.get('rls_active') is True,'probe_identity')
            if probe.get('visible_versions')!=n:
                print(f'Visibility mismatch: user={uid}; visible={probe.get("visible_versions")}; expected={n}. Check MITRE approval.')
                raise RuntimeError('baseline_mismatch')
            require(len(search(uid))==(50 if n else 0),'default_search_count')
            print(f'E01 PASS - user={uid}; RLS active; visible={n}')
        require(len(set(tokens.values()))==3,'token_collision')
        rows=search(a,limit=100)
        require(len(rows)==100 and search(a,limit=1)==rows[:1] and search(b,limit=100)==rows,'limit_or_same_org')
        require(search(a)==rows[:50],'default_limit')
        status,listing,_=request('GET',LIST_PATH+'?limit=100',token=tokens[a])
        require(status==200 and [r['version_id'] for r in listing['items']]==[r['version_id'] for r in rows],'list_search_mismatch')
        sample=rows[0]; sid=sample['stix_id']; typ=sample['object_type']
        by_id=search(a,q=sid.upper(),object_type=typ,limit=100)
        require(sample in by_id and search(b,q=sid,object_type=typ,limit=100)==by_id,'id_search_mismatch')
        named=select_named_fixture(search,a,rows)
        print(f'E02 fixture selected - object_type={named["object_type"]}')
        name=named['name']; name_results=search(a,q=name.swapcase(),object_type=named['object_type'],limit=100)
        require(named in name_results,'name_search_mismatch')
        require(search(b,q=name,object_type=named['object_type'],limit=100)==name_results,'same_org_name_search_mismatch')
        status,detail,_=request('GET',LIST_PATH+'/'+str(named['version_id']),token=tokens[a])
        require(status==200 and detail['payload'].get('name')==name and detail['stix_id']==named['stix_id'],'detail_search_mismatch')
        require(not search(a,q=sid,object_type='__cti_nonexistent_type__'),'combined_filter_failed')
        print('E02 PASS - limits, ordering, name/ID search, type filters and list/detail consistency')
        for uid in (c,a,b,c):
            result=search(uid,q=sid,object_type=typ,limit=100)
            require(result==([] if uid==c else by_id),'alternating_actor_mismatch')
        require(not search(c,q=name) and not search(c,q=sid,user_id=1,organization_id=1,db_role='cti_api_demo_login'),'foreign_override')
        print('E03 PASS - foreign search empty; alternating actors and actor override denied')
        for params in ({'limit':0},{'limit':101},{'q':'x'*201},{'object_type':'x'*101}): search(a,expected=422,**params)
        for token in (None,'invalid','x'*43): require(request('GET',SEARCH_PATH,token=token)[0]==401,'invalid_token_accepted')
        for q in ("' OR 1=1 --",'%', '_'):
            search(a,q=q,limit=10)
            require(not search(c,q=q,limit=10),'foreign_literal_search')
        print('E04 PASS - invalid parameters/tokens rejected; literal search inputs verified')
        require(request('POST','/api/v1/auth/logout',token=tokens[a])[0]==200,'logout_failed')
        search(a,expected=401); require(search(b,q=sid,object_type=typ,limit=100)==by_id and not search(c,q=sid),'logout_isolation')
        print('E05 PASS - logout isolation')
        for uid in (b,c):
            require(request('POST','/api/v1/auth/logout',token=tokens[uid])[0]==200,'cleanup_logout_failed'); search(uid,expected=401)
        print('E06 PASS - all test sessions revoked')
    finally:
        for token in tokens.values():
            try: request('POST','/api/v1/auth/logout',token=token)
            except Exception: pass
    print('4.5.E STIX SEARCH VERIFIED - LIST DETAIL SEARCH ENABLED')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
