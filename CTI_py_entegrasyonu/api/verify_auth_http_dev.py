"""Real loopback HTTP smoke test; no passwords or tokens printed."""
import getpass
import json
import secrets
import warnings
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError

BASE = 'http://127.0.0.1:8002'
TITLE = 'CTI isolated multi-user auth DEV 4.4.F'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = build_opener(ProxyHandler({}), NoRedirect())


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def request(method, path, data=None, token=None):
    headers = {'Content-Type':'application/json'}
    if token is not None:
        headers['Authorization']='Bearer '+token
    req = Request(BASE+path, data=json.dumps(data).encode() if data is not None else None,
                  headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read()), resp.headers.get('Cache-Control')
    except HTTPError as exc:
        with exc:
            return exc.code, {}, exc.headers.get('Cache-Control')


def main():
    warnings.simplefilter('error', getpass.GetPassWarning)
    status, schema, _ = request('GET','/openapi.json')
    require(status==200 and schema['info']['title']==TITLE and set(schema['paths'])=={
        '/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'}, 'wrong_test_server')
    print('F00 PASS - isolated authentication-only server')
    expected = {1:'demo@example.invalid',900000000441:'analyst@example.invalid',900000000442:'foreign@example.invalid'}
    tokens={}
    profiles={}
    try:
        for uid,email in expected.items():
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                status,body,cache=request('POST','/api/v1/auth/login',{'email':email,'password':password})
            finally:
                del password
            require(status==200 and cache=='no-store' and body.get('expires_in')==1800 and body.get('token_type')=='bearer', f'login_failed_{uid}_{status}')
            tokens[uid]=body['access_token']
            status,profile,cache=request('GET','/api/v1/auth/me',token=tokens[uid])
            require(status==200 and cache=='no-store' and profile.get('user_id')==uid and profile.get('email')==email and profile.get('authenticated') is True,f'profile_mismatch_{uid}_{status}')
            profiles[uid]=profile['organization_id']
            print(f'F01 PASS - user={uid} HTTP login and /me')
        require(len(set(tokens.values()))==3 and profiles[1]==profiles[900000000441]==1 and profiles[900000000442]!=1,'identity_isolation_failed')
        print('F02 PASS - distinct tokens and organization profiles')
        for email in ('demo@example.invalid','unknown@example.invalid'):
            status,_,_=request('POST','/api/v1/auth/login',{'email':email,'password':secrets.token_urlsafe(32)})
            require(status==401,f'expected_401_got_{status}')
        print('F03 PASS - incorrect password and unknown email rejected')
        for token in (None,'a'*43):
            require(request('GET','/api/v1/auth/me',token=token)[0]==401,'invalid_session_accepted')
        for token in tokens.values():
            require(request('GET','/api/v1/stix/versions',token=token)[0]==404,'data_route_exposed')
        print('F04 PASS - invalid sessions rejected; STIX unavailable in this app')
        require(request('POST','/api/v1/auth/logout',token=tokens[1])[0]==200,'logout_failed')
        require(request('GET','/api/v1/auth/me',token=tokens[1])[0]==401,'logged_out_token_accepted')
        for uid in (900000000441,900000000442):
            status,body,_=request('GET','/api/v1/auth/me',token=tokens[uid])
            require(status==200 and body['user_id']==uid,'unrelated_session_changed')
        print('F05 PASS - logout isolated; remaining sessions valid')
        for uid in (900000000441,900000000442):
            require(request('POST','/api/v1/auth/logout',token=tokens[uid])[0]==200,'cleanup_logout_failed')
            require(request('GET','/api/v1/auth/me',token=tokens[uid])[0]==401,'cleanup_session_active')
        print('F06 PASS - all test sessions revoked')
    finally:
        for token in tokens.values():
            try: request('POST','/api/v1/auth/logout',token=token)
            except Exception: pass
    print('4.4.F ISOLATED HTTP AUTH VERIFIED - STIX NOT ENABLED')


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        # Only show internally generated error codes, never external exception content.
        print('FAIL:',type(exc).__name__, str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None
