"""4.5.C real HTTP list verification; loopback only, no secrets printed."""
from datetime import datetime
import getpass
import warnings
from api.verify_actor_http_dev import request, require
from api.stix_list_actor_dev import TITLE, LIST_PATH
from api.actor_http_dev import PROBE_PATH


def main():
    warnings.simplefilter('error', getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and set(spec['paths'])=={
        '/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout',PROBE_PATH,LIST_PATH},'wrong_test_server')
    print('C00 PASS - isolated actor-bound STIX list server')
    users=((1,'demo@example.invalid',31796),(900000000441,'analyst@example.invalid',31796),
           (900000000442,'foreign@example.invalid',0))
    tokens={}
    def listing(uid,limit=50,oldest=False,extra='',default=False):
        path=LIST_PATH if default else LIST_PATH+f'?limit={limit}&oldest_first={str(oldest).lower()}'+extra
        status,body,cache=request('GET',path,token=tokens[uid])
        n=0 if uid==900000000442 else limit
        require(status==200 and cache=='no-store',f'list_http_{uid}_{status}')
        require(set(body)=={'count','limit','oldest_first','items'} and body['limit']==limit and body['oldest_first'] is oldest and body['count']==len(body['items'])==n,f'list_contract_{uid}')
        rows=body['items']; keys=[]
        for row in rows:
            require(set(row)=={'version_id','stix_id','ingested_at'} and type(row['version_id']) is int and row['version_id']>0 and row['version_id'] not in (4,5,6) and isinstance(row['stix_id'],str) and bool(row['stix_id']),'bad_list_row')
            dt=datetime.fromisoformat(row['ingested_at'].replace('Z','+00:00'))
            require(dt.utcoffset() is not None,'timestamp_missing_zone')
            keys.append((dt,row['version_id']))
        require(len(set(r['version_id'] for r in rows))==len(rows) and keys==sorted(keys,reverse=not oldest),'list_order_or_duplicates')
        return rows
    try:
        for uid,email,expected in users:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try: status,body,cache=request('POST','/api/v1/auth/login',{'email':email,'password':password})
            finally: del password
            require(status==200 and cache=='no-store',f'login_failed_{uid}_{status}')
            tokens[uid]=body['access_token']
            status,profile,cache=request('GET','/api/v1/auth/me',token=tokens[uid])
            require(status==200 and profile.get('user_id')==uid and profile.get('email')==email,f'profile_mismatch_{uid}')
            status,probe,cache=request('GET',PROBE_PATH,token=tokens[uid])
            require(status==200 and probe.get('user_id')==uid and probe.get('rls_active') is True,'probe_identity')
            if probe.get('visible_versions')!=expected:
                print(f'Visibility mismatch: user={uid}; visible={probe.get("visible_versions")}; expected={expected}. Check MITRE approval.')
                raise RuntimeError('baseline_mismatch')
            rows=listing(uid,default=True)
            print(f'C01 PASS - user={uid}; default list={len(rows)}; RLS active')
        a,b,c=(x[0] for x in users)
        require(len(set(tokens.values()))==3,'token_collision')
        for uid in (a,b):
            for oldest in (False,True):
                large=listing(uid,100,oldest)
                require(listing(uid,1,oldest)==large[:1],'limit_prefix_mismatch')
        require(listing(a,100)==listing(b,100),'same_org_list_mismatch')
        print('C02 PASS - limits 1/50/100, ascending/descending ordering and same-org results')
        for uid in (c,a,c,b,c): listing(uid,1)
        listing(c,100,True,'&user_id=1&organization_id=1&db_role=cti_api_demo_login')
        print('C03 PASS - foreign lists empty; alternating tokens and actor override denied')
        for suffix in ('?limit=0','?limit=101','?limit=-1','?limit=abc','?oldest_first=unknown','?limit=1%3BSELECT'):
            require(request('GET',LIST_PATH+suffix,token=tokens[a])[0]==422,'invalid_parameter_accepted')
        for t in (None,'invalid','x'*43):
            require(request('GET',LIST_PATH,token=t)[0]==401,'invalid_token_accepted')
        for path in (LIST_PATH+'/7','/api/v1/stix/search'):
            require(request('GET',path,token=tokens[a])[0]==404,'unexpected_stix_route')
        print('C04 PASS - invalid parameters and tokens rejected; detail/search still closed')
        require(request('POST','/api/v1/auth/logout',token=tokens[a])[0]==200,'logout_failed')
        require(request('GET',LIST_PATH,token=tokens[a])[0]==401,'logged_out_token_accepted')
        listing(b,1); listing(c,1)
        print('C05 PASS - logout isolation')
        for uid in (b,c):
            require(request('POST','/api/v1/auth/logout',token=tokens[uid])[0]==200,'cleanup_logout_failed')
            require(request('GET',LIST_PATH,token=tokens[uid])[0]==401,'cleanup_token_accepted')
        print('C06 PASS - all test sessions revoked')
    finally:
        for t in tokens.values():
            try: request('POST','/api/v1/auth/logout',token=t)
            except Exception: pass
    print('4.5.C STIX LIST VERIFIED - DETAIL AND SEARCH NOT ENABLED')


if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
