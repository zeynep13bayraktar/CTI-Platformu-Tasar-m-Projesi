"""Live access-profile verification. Read-only, loopback 8003, no secrets logged."""
import getpass
import warnings
from api.verify_stix_combined_actor_dev import request
from api.verify_actor_http_dev import require
from api.auth_access_actor_dev import TITLE, ACCESS_PATH

LOGIN='/api/v1/auth/login'
ME='/api/v1/auth/me'
LOGOUT='/api/v1/auth/logout'
LIST='/api/v1/stix/versions'
USERS=(
 (1,1,'demo@example.invalid','els','CTI v2 Viewer',{'stix.object.read'}),
 (900000000441,1,'analyst@example.invalid','els','CTI v2 Analyst',{'stix.object.read','source.document.read','taxii.collection.read'}),
 (900000000442,900000000441,'foreign@example.invalid','CTI 4.4 isolated development organization','CTI v2 Viewer',{'stix.object.read'}),
)

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and set(spec['paths'])=={
        LOGIN,ME,LOGOUT,ACCESS_PATH,LIST,LIST+'/{version_id}',
        '/api/v1/stix/search','/api/v1/dev/actor-check'},'wrong_test_server')
    print('C00 PASS - access profile API and eight routes')
    tokens={}; expected={}
    def call(method,path,token=None,data=None,status=200):
        code,body,cache=request(method,path,data=data,token=token)
        require(code==status and cache=='no-store',f'http_expected_{status}_got_{code}')
        return body
    def check(uid,path=ACCESS_PATH):
        body=call('GET',path,tokens[uid]); org,email,name,role,perms=expected[uid]
        require(set(body)=={'user_id','organization_id','email','organization_name','assigned_roles','effective_permissions'}
                and body['user_id']==uid and body['organization_id']==org and body['email']==email
                and body['organization_name']==name and body['assigned_roles']==[role]
                and isinstance(body['effective_permissions'],list)
                and set(body['effective_permissions'])==perms and len(body['effective_permissions'])==len(perms),
                'access_profile_mismatch_'+str(uid))
        return body
    try:
        for uid,org,email,name,role,perms in USERS:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try: issued=call('POST',LOGIN,data={'email':email,'password':password})
            finally: del password
            token=issued.get('access_token')
            require(isinstance(token,str) and bool(token),'invalid_login_token')
            tokens[uid]=token
            require(issued.get('expires_in')==1800 and issued.get('token_type')=='bearer','login_contract')
            expected[uid]=(org,email,name,role,perms)
            require(call('GET',ME,token)=={'user_id':uid,'organization_id':org,'email':email,'authenticated':True},'me_contract')
            check(uid)
            print(f'C01 PASS - user={uid}; organization={org}; role={role}; permissions={len(perms)}')
        a,b,c=[u[0] for u in USERS]
        require(len(set(tokens.values()))==3,'token_isolation')
        for uid in (c,a,b,c): check(uid,ACCESS_PATH+'?user_id=1&organization_id=1&db_role=cti_api_demo_login')
        print('C02 PASS - own access profile only; actor override ignored')
        for token in (None,'invalid','x'*43):
            body=call('GET',ACCESS_PATH,token,status=401)
            require(body=={'detail':'Invalid credentials or session'},'unexpected_error_body')
        print('C03 PASS - invalid tokens rejected')
        # No fixed MITRE count assumption: the profile feature does not depend on review approval.
        for uid in (a,b,c):
            listing=call('GET',LIST+'?limit=1',tokens[uid]); items=listing.get('items')
            require(isinstance(items,list) and len(items)<=1 and listing.get('count')==len(items),'list_contract')
            require(not items if uid==c else True,'foreign_list_leak')
        print('C04 PASS - existing me/list routes preserved; foreign list empty')
        call('POST',LOGOUT,tokens[a]); call('GET',ACCESS_PATH,tokens[a],status=401)
        check(b); check(c)
        print('C05 PASS - logout isolation')
        for uid in (b,c):
            call('POST',LOGOUT,tokens[uid]); call('GET',ACCESS_PATH,tokens[uid],status=401)
        print('C06 PASS - all test sessions revoked')
    finally:
        for token in tokens.values():
            try: request('POST',LOGOUT,token=token)
            except Exception: pass
    print('4.6.C LIVE ACCESS PROFILE VERIFIED - FRONTEND PERMISSIONS NOT ENABLED')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
