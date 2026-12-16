"""T164 local-only real main runtime and TCP/proxy acceptance; never enrolls or writes SQL."""
import argparse, getpass, http.client, json, os, re, socket, warnings
from pathlib import Path
from cti14_relation_diagnostic import RUN_ID
from cti14_restore_rehearsal import require,digest
from cti14_main_enroll import SCOPE,ROLE,check_hba,check_rows
from cti_main_runtime_candidate import MainRuntimeCandidate,PATHS,valid_role
from cti_main_vault import load_vault,sha
from cti_app_rehearsal.runtime import principal_of

API_PORT=8003; UI_PORT=5173; HOST='127.0.0.1'
TITLE='CTI local main API'; VERSION='0.14.164'
PERMISSIONS={'stix.object.read','source.document.read','taxii.collection.read'}
DENIED=('/data/pipeline','/data/sharing/summary','/admin/iam/summary','/monitoring/audit')
GETS=('/auth/me','/auth/access','/stix/versions','/stix/versions/26705','/stix/search','/stix/graph/26705','/stix/mitre','/stix/dashboard','/data/sources','/data/taxii/catalog',*DENIED,'/monitoring/health')
UI_CHECKS=('real account login and verified profile / Analyst permissions','dashboard and STIX exactly one visible version; detail opens','search and source metadata are live; TAXII empty','MITRE empty (no real approval), privileged menus not accessible','health API and DB only; other services not checked','logout returns to login; no demo used')

def validate_records(migration,plan,hba,enrolled,pending):
    ident=migration['main_identity']
    require(all(x['main_identity']==ident for x in (plan,hba,enrolled,pending)),'Acceptance identity mismatch')
    require(migration['run_id']==plan['run_id']==hba['run_id']==enrolled['run_id']==RUN_ID and enrolled['scope']==SCOPE,'Wrong acceptance chain')
    role=enrolled['role']; require(valid_role(role) and role==plan['planned_role']==hba['role']==pending['role'],'Wrong accepted role')
    require(all(enrolled[k]==pending[k] for k in ('user_id','role_oid','vault_sha256','extra_acl_digest')) and enrolled['main_snapshot']==pending['snapshot'],'Enrollment / precommit mismatch')
    s=enrolled['main_snapshot']; require(len(s['data'])==59 and all(s['data'][n][0]==1 for n in ('users','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles')),'Expected one accepted identity')
    require(re.fullmatch(r'[0-9a-f]{64}',enrolled['vault_sha256']) is not None,'Invalid accepted vault hash')

def context():
    from api.db import plain_path,dpapi
    import cti14_hba_scope as h
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment')
    base=plain_path(Path(os.environ['LOCALAPPDATA']),True)
    root=base/'ELS_CTI_stage14_rehearsal'/RUN_ID; out=root/'main_cutover_t159'
    for p in (root.parent,root,out,out/'hba_scope_t162'):plain_path(p,True)
    require(not (root/'cluster'/'postmaster.pid').exists(),'Stop rehearsal first')
    m=h.read_json(out/'main_migration_accepted.json'); plan=h.read_json(out/'main_runtime_prepare.json'); hb=h.read_json(out/'hba_scope_t162'/'accepted.json'); e=h.read_json(out/'main_enroll_accepted.json'); p=h.read_json(out/'main_enroll_precommit.json')
    validate_records(m,plan,hb,e,p)
    live=plain_path(Path(hb['hba_file']),False); require(sha(live.read_bytes())==hb['live_sha256'],'Accepted HBA bytes changed')
    def loader():
        r=load_vault(base/'ELS_CTI_main_app_v1',e['main_identity'],e['vault_sha256'],dpapi,plain_path)
        require((r.db_role,r.db_role_oid,r.user_id,r.organization_id)==(e['role'],e['role_oid'],e['user_id'],1),'Vault actor differs from accepted enrollment')
        return [r]
    return out,m,plan,hb,e,loader

def app_for(runtime):
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app=runtime.app(); app.title=TITLE; app.version=VERSION; app.openapi_schema=None
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=['127.0.0.1','localhost'])
    return app

def serve(ctx):
    import uvicorn
    out,m,plan,hb,e,loader=ctx
    runtime=MainRuntimeCandidate(e['main_identity']['database_oid'],loader)
    with runtime.connection(principal_of(loader()[0])) as c:
        require(c.execute('SELECT count(*) FROM cti.stix_object_versions').fetchone()==(1,),'Expected inactive MITRE visibility')
    app=app_for(runtime); require(set(app.openapi()['paths'])==PATHS,'Unexpected API contract')
    print('T164A PASS - accepted vault, HBA bytes, actor identity and one visible STIX version; 17 routes',flush=True)
    print('T164 MAIN LOCAL API listening target 127.0.0.1:8003; stop with Ctrl+C',flush=True)
    # No admin secret, environment override, reload, public binding, access logs or forwarded headers.
    uvicorn.run(app,host=HOST,port=API_PORT,workers=1,reload=False,access_log=False,proxy_headers=False)

def request(port,method,path,status,token=None,body=None,cache=True):
    require(port in (API_PORT,UI_PORT) and path.startswith('/') and not path.startswith('//'),'Invalid local request target')
    c=http.client.HTTPConnection(HOST,port,timeout=45)
    headers={'Accept':'application/json'}
    if token:headers['Authorization']='Bearer '+token
    raw=None
    if body is not None:raw=json.dumps(body).encode('utf-8');headers['Content-Type']='application/json'
    try:
        c.request(method,path,body=raw,headers=headers); r=c.getresponse()
        require(r.status==status,f'HTTP {port} {method} {path}: expected {status}, got {r.status}')
        require('application/json' in (r.getheader('Content-Type') or '').lower(),'Unexpected response type: '+path)
        if cache:require(r.getheader('Cache-Control')=='no-store','Missing no-store: '+path)
        if status==401:require((r.getheader('WWW-Authenticate') or '').lower()=='bearer','Missing bearer challenge')
        data=r.read(16_000_001);require(len(data)<=16_000_000,'Response too large')
        return json.loads(data)
    finally:c.close()

def proof_identity(me,access,r):
    require(all((d['user_id'],d['organization_id'],d['email'])==(r.user_id,1,r.email) for d in (me,access)) and me['authenticated'] is True,'HTTP identity mismatch')
    require(set(access['effective_permissions'])==PERMISSIONS,'Unexpected HTTP permissions')

def tcp(ctx):
    from cti14_main_cutover import write_new
    out,_,_,_,e,loader=ctx; marker=out/'main_tcp_accepted.json'
    require(not marker.exists(),'TCP already accepted; do not repeat')
    spec=request(API_PORT,'GET','/openapi.json',200,cache=False)
    require(spec['info']['title']==TITLE and spec['info']['version']==VERSION and set(spec['paths'])==PATHS,'Wrong local API server; do not enter application password')
    def direct(method,p,s,t=None,b=None):return request(API_PORT,method,'/api/v1'+p,s,t,b)
    def proxy(method,p,s,t=None,b=None):return request(UI_PORT,method,'/api/v1'+p,s,t,b)
    for p in GETS:proxy('GET',p,401)
    direct('GET','/auth/me',401)
    print('T164B PASS - main OpenAPI contract; Vite proxy protected endpoints reachable with 401',flush=True)
    r=loader()[0]; warnings.simplefilter('error',getpass.GetPassWarning)
    pw=getpass.getpass('Application password (NOT postgres): ')
    token=direct('POST','/auth/login',200,b={'email':r.email,'password':pw})['access_token'];del pw
    require(isinstance(token,str) and re.fullmatch(r'[A-Za-z0-9_-]{43}',token),'Invalid token')
    logged_out=False
    try:
        proof_identity(direct('GET','/auth/me',200,token),proxy('GET','/auth/access',200,token),r)
        proof_identity(proxy('GET','/auth/me',200,token),direct('GET','/auth/access',200,token),r)
        listing=proxy('GET','/stix/versions',200,token); search=proxy('GET','/stix/search',200,token)
        require(listing['count']==search['count']==1 and listing['items'][0]['version_id']==26705,'Unexpected visible STIX result')
        for p in ('/stix/versions/26705','/stix/graph/26705','/stix/dashboard'):proxy('GET',p,200,token)
        require(proxy('GET','/stix/mitre',200,token)['matrices']==[],'MITRE must be inactive')
        require(proxy('GET','/data/sources',200,token)['totals']['sources']>0,'Missing scoped sources')
        require(proxy('GET','/data/taxii/catalog',200,token)['totals']=={'collections':0,'memberships':0},'Unexpected TAXII inventory')
        for p in DENIED:proxy('GET',p,403,token)
        for vid in (4,5,6):proxy('GET',f'/stix/versions/{vid}',404,token)
        h=proxy('GET','/monitoring/health',200,token)
        require(h['organization_id']==1 and h['api']=='responded' and h['database']=='actor_roundtrip_ok' and all(h[k]=='not_checked' for k in ('collector','validator','importer','taxii')),'Unexpected health claim')
        print('T164C PASS - same token direct and proxy, all real Analyst GET contracts, MITRE inactive and privileged denial',flush=True)
        require(proxy('POST','/auth/logout',200,token)['status']=='logged_out','Logout not verified');logged_out=True
        for p in GETS:proxy('GET',p,401,token)
        direct('GET','/auth/me',401,token)
    finally:
        if not logged_out:
            try:direct('POST','/auth/logout',200,token)
            except Exception:pass
    write_new(marker,{'scope':'T164 real TCP API and Vite proxy; browser pending','run_id':RUN_ID,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256'],'version':VERSION})
    print('T164D PASS - same token revoked on both paths; private TCP acceptance written',flush=True)
    print('STAGE 14 TCP API AND PROXY VERIFIED - MANUAL UI ACCEPTANCE PENDING',flush=True)

def verify(ctx):
    import cti14_main_cutover as cut
    import cti14_mitre_install as mitre
    import cti14_hba_scope as h
    out,m,plan,hb,e,loader=ctx; final=out/'main_local_runtime_accepted.json'
    require(not final.exists(),'Already accepted; do not repeat')
    tcp_marker=h.read_json(out/'main_tcp_accepted.json')
    require(tcp_marker=={'scope':'T164 real TCP API and Vite proxy; browser pending','run_id':RUN_ID,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256'],'version':VERSION},'TCP acceptance mismatch')
    print('Stop both Uvicorn and Vite, close browser; other main clients/writers must remain stopped.')
    for i,item in enumerate(UI_CHECKS,1):print(f'{i}. {item}')
    require(input('Only if all six manual UI checks passed, type ACCEPT-LOCAL-UI-14: ').strip()=='ACCEPT-LOCAL-UI-14','Manual acceptance not confirmed')
    for port in (API_PORT,UI_PORT):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
            probe.settimeout(2);require(probe.connect_ex((HOST,port))!=0,'Stop API and Vite before final verification')
    warnings.simplefilter('error',getpass.GetPassWarning); pw=getpass.getpass('MAIN postgres password (read only): ')
    r=loader()[0]
    with cut.connect(pw,True) as c:
        cut.guard(c,e['main_identity'],True);mitre.setup(c);cut.check_dynamic(c);check_hba(c,out,m,plan,hb)
        rid=c.execute('SELECT id FROM cti.roles WHERE name=%s',(ROLE,)).fetchone()[0];check_rows(c,r,rid)
        snap,_,extra=mitre.capture(c)
        require(snap==e['main_snapshot'] and digest(extra)==e['extra_acl_digest'],'Checked main changed since T163')
    cut.write_new(final,{'scope':'T164 local TCP/proxy proof + operator-reported manual UI + read-only main snapshot','run_id':RUN_ID,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256'],'main_snapshot':e['main_snapshot'],'extra_acl_digest':e['extra_acl_digest'],'manual_ui_operator_confirmed':list(UI_CHECKS)})
    print('T164E PASS - operator reported six UI checks; not automated browser proof',flush=True)
    print('T164F PASS - exact T163 main snapshot, HBA and inactive MITRE rechecked',flush=True)
    print('STAGE 14 LOCAL MAIN RUNTIME ACCEPTED - STAGE 15 E2E PENDING',flush=True)

def main():
    parser=argparse.ArgumentParser();g=parser.add_mutually_exclusive_group(required=True)
    for s in ('serve','tcp-check','verify'):g.add_argument('--'+s,action='store_true')
    args=parser.parse_args();ctx=context()
    if args.serve:serve(ctx)
    elif args.tcp_check:tcp(ctx)
    else:verify(ctx)

if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:print('Stopped by operator.')
    except Exception as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__)
        print('Stop; preserve private records. Never rerun enrollment/migration or send passwords/vault/tokens.')
        raise SystemExit(1) from None
