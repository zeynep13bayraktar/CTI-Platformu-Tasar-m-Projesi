"""Real HTTP probe for 4.5.B. Only loopback, no passwords/tokens logged."""
import getpass
import json
import warnings
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError
from api.actor_http_dev import TITLE, PROBE_PATH

BASE='http://127.0.0.1:8003'

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER=build_opener(ProxyHandler({}),NoRedirect())

def request(method,path,data=None,token=None):
    headers={'Content-Type':'application/json'}
    if token is not None: headers['Authorization']='Bearer '+token
    req=Request(BASE+path,data=json.dumps(data).encode() if data is not None else None,
                headers=headers,method=method)
    try:
        with OPENER.open(req,timeout=45) as r:
            return r.status,json.loads(r.read()),r.headers.get('Cache-Control')
    except HTTPError as exc:
        with exc: return exc.code,{},exc.headers.get('Cache-Control')

def require(condition,code):
    if not condition: raise RuntimeError(code)

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json')
    require(status==200 and spec['info']['title']==TITLE and set(spec['paths'])=={
        '/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout',PROBE_PATH},'wrong_test_server')
    print('B00 PASS - isolated actor-bound HTTP server')
    expected={1:('demo@example.invalid',31796),900000000441:('analyst@example.invalid',31796),
              900000000442:('foreign@example.invalid',0)}
    tokens={}; profiles={}
    def probe(uid,path=PROBE_PATH):
        status,body,cache=request('GET',path,token=tokens[uid])
        n=expected[uid][1]
        if status==200 and body.get('visible_versions')!=n:
            print(f'B02 visibility mismatch: user={uid}; visible={body.get("visible_versions")}; expected={n}. Check MITRE approval.')
        require(status==200 and cache=='no-store' and body=={
            'user_id':uid,'organization_id':profiles[uid],'rls_active':True,'visible_versions':n},f'probe_mismatch_{uid}_{status}')
    try:
        for uid,(email,n) in expected.items():
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try: status,body,cache=request('POST','/api/v1/auth/login',{'email':email,'password':password})
            finally: del password
            require(status==200 and cache=='no-store' and body.get('expires_in')==1800 and body.get('token_type')=='bearer',f'login_failed_{uid}_{status}')
            tokens[uid]=body['access_token']
            status,profile,cache=request('GET','/api/v1/auth/me',token=tokens[uid])
            require(status==200 and cache=='no-store' and profile.get('user_id')==uid and profile.get('email')==email and profile.get('authenticated') is True,f'profile_mismatch_{uid}_{status}')
            profiles[uid]=profile['organization_id']
            probe(uid)
            print(f'B01-B02 PASS - user={uid}; RLS active; visible={n}')
        require(len(set(tokens.values()))==3 and profiles[1]==profiles[900000000441]==1 and profiles[900000000442]!=1,'identity_isolation_failed')
        for uid in (900000000442,1,900000000441,900000000442): probe(uid)
        probe(900000000442,PROBE_PATH+'?user_id=1&organization_id=1&db_role=cti_api_demo_login')
        print('B03 PASS - alternating tokens; request parameters cannot override actor')
        for t in (None,'invalid','x'*43):
            require(request('GET',PROBE_PATH,token=t)[0]==401,'invalid_token_accepted')
        for t in tokens.values():
            require(request('GET','/api/v1/stix/versions',token=t)[0]==404,'stix_route_exposed')
        print('B04 PASS - invalid tokens rejected; STIX routes still closed')
        require(request('POST','/api/v1/auth/logout',token=tokens[1])[0]==200,'logout_failed')
        require(request('GET',PROBE_PATH,token=tokens[1])[0]==401,'logged_out_token_accepted')
        for uid in (900000000441,900000000442): probe(uid)
        print('B05 PASS - logout does not change other actors')
        for uid in (900000000441,900000000442):
            require(request('POST','/api/v1/auth/logout',token=tokens[uid])[0]==200,'cleanup_logout_failed')
            require(request('GET',PROBE_PATH,token=tokens[uid])[0]==401,'cleanup_token_accepted')
        print('B06 PASS - all test sessions revoked')
    finally:
        for t in tokens.values():
            try: request('POST','/api/v1/auth/logout',token=t)
            except Exception: pass
    print('4.5.B ACTOR HTTP BRIDGE VERIFIED - STIX ROUTES NOT ENABLED')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
