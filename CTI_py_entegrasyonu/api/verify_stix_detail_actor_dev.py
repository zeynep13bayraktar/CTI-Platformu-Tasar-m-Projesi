"""4.5.D live HTTP detail verification. No payloads or secrets printed."""
from datetime import datetime
import getpass
import warnings
from api.verify_actor_http_dev import request, require
from api.stix_detail_actor_dev import TITLE, DETAIL_PATH, MAX_ID
from api.stix_list_actor_dev import LIST_PATH
from api.actor_http_dev import PROBE_PATH


def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and set(spec['paths'])=={
        '/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout',PROBE_PATH,LIST_PATH,DETAIL_PATH},'wrong_test_server')
    print('D00 PASS - isolated actor-bound STIX detail server')
    users=((1,'demo@example.invalid',31796),(900000000441,'analyst@example.invalid',31796),
           (900000000442,'foreign@example.invalid',0))
    a,b,c=(x[0] for x in users)
    tokens={}
    def detail(uid,vid,expected=200,suffix=''):
        status,body,cache=request('GET',LIST_PATH+'/'+str(vid)+suffix,token=tokens[uid])
        require(status==expected and cache=='no-store',f'detail_http_{uid}_{vid}_{status}')
        if expected==200:
            require(set(body)=={'version_id','stix_id','object_type','ingested_at','payload'} and body['version_id']==vid and isinstance(body['payload'],dict) and body['payload'].get('id')==body['stix_id'] and body['payload'].get('type')==body['object_type'],'bad_detail_contract')
            dt=datetime.fromisoformat(body['ingested_at'].replace('Z','+00:00'))
            require(dt.utcoffset() is not None,'timestamp_missing_zone')
        return body
    try:
        for uid,email,expected in users:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try: status,body,cache=request('POST','/api/v1/auth/login',{'email':email,'password':password})
            finally: del password
            require(status==200 and cache=='no-store',f'login_failed_{uid}_{status}')
            tokens[uid]=body['access_token']
            status,profile,_=request('GET','/api/v1/auth/me',token=tokens[uid])
            require(status==200 and profile.get('user_id')==uid and profile.get('email')==email,'profile_mismatch')
            status,probe,_=request('GET',PROBE_PATH,token=tokens[uid])
            require(status==200 and probe.get('user_id')==uid and probe.get('rls_active') is True,'probe_identity')
            if probe.get('visible_versions')!=expected:
                print(f'Visibility mismatch: user={uid}; visible={probe.get("visible_versions")}; expected={expected}. Check MITRE approval.')
                raise RuntimeError('baseline_mismatch')
            print(f'D01 PASS - user={uid}; RLS active; visible={expected}')
        require(len(set(tokens.values()))==3,'token_collision')
        status,body,cache=request('GET',LIST_PATH+'?limit=3',token=tokens[a])
        require(status==200 and cache=='no-store' and body.get('count')==len(body['items'])==3,'sample_list_failed')
        samples=body['items']
        for row in samples:
            vid=row['version_id']
            d=detail(a,vid)
            require(all(d[k]==row[k] for k in ('version_id','stix_id','ingested_at')),'list_detail_mismatch')
            require(detail(b,vid)==d,'same_org_detail_mismatch')
            detail(c,vid,404)
        print('D02 PASS - list/detail consistency; same-org full payloads; foreign denied')
        vid=samples[0]['version_id']
        for uid in (c,a,c,b,c): detail(uid,vid,404 if uid==c else 200)
        detail(c,vid,404,'?user_id=1&organization_id=1&db_role=cti_api_demo_login')
        for uid in (a,b,c):
            for hidden in (4,5,6,MAX_ID): detail(uid,hidden,404)
        print('D03 PASS - alternating actors; override denied; restricted and missing IDs return 404')
        for invalid in (0,-1,MAX_ID+1,'abc','7%3BSELECT','1.5'):
            detail(a,invalid,422)
        for t in (None,'invalid','x'*43):
            require(request('GET',LIST_PATH+'/'+str(vid),token=t)[0]==401,'invalid_token_accepted')
        require(request('GET','/api/v1/stix/search',token=tokens[a])[0]==404,'unexpected_search_route')
        print('D04 PASS - invalid IDs and tokens rejected; search still closed')
        require(request('POST','/api/v1/auth/logout',token=tokens[a])[0]==200,'logout_failed')
        detail(a,vid,401); detail(b,vid); detail(c,vid,404)
        print('D05 PASS - logout isolation')
        for uid in (b,c):
            require(request('POST','/api/v1/auth/logout',token=tokens[uid])[0]==200,'cleanup_logout_failed')
            detail(uid,vid,401)
        print('D06 PASS - all test sessions revoked')
    finally:
        for t in tokens.values():
            try: request('POST','/api/v1/auth/logout',token=t)
            except Exception: pass
    print('4.5.D STIX DETAIL VERIFIED - SEARCH NOT ENABLED')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
