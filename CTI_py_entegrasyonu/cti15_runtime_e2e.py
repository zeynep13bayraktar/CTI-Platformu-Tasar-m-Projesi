"""T165: local main API session/restart proof; no database/config writes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import getpass
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import warnings

HOST='127.0.0.1'
API_PORT=8003
UI_PORT=5173
ROOT=Path(__file__).resolve().parent
SCOPE='T165 local main TCP session isolation, bounded concurrent reads, login limit and abrupt API restart; no DB service or browser outage test'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def port_open(port):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex((HOST,port))==0


def assert_stopped():
    require(not port_open(API_PORT) and not port_open(UI_PORT),'Stop existing Uvicorn and Vite; no process will be killed')


def check_receipt(receipt, tcp, e, run_id, version, ui_checks):
    common={'run_id':run_id,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256']}
    require(tcp=={**common,'scope':'T164 real TCP API and Vite proxy; browser pending','version':version},'T164 TCP receipt mismatch')
    require(receipt=={**common,'scope':'T164 local TCP/proxy proof + operator-reported manual UI + read-only main snapshot','main_snapshot':e['main_snapshot'],'extra_acl_digest':e['extra_acl_digest'],'manual_ui_operator_confirmed':list(ui_checks)},'T164 local runtime receipt mismatch')


def check_main(ctx, password):
    import cti14_main_cutover as cut
    import cti14_mitre_install as mitre
    from cti14_main_enroll import ROLE,check_hba,check_rows
    from cti14_restore_rehearsal import digest
    out,m,plan,hb,e,loader=ctx
    assert_stopped()
    r=loader()[0]
    with cut.connect(password,True) as c:
        cut.guard(c,e['main_identity'],True)
        mitre.setup(c);cut.check_dynamic(c);check_hba(c,out,m,plan,hb)
        rid=c.execute('SELECT id FROM cti.roles WHERE name=%s',(ROLE,)).fetchone()[0]
        check_rows(c,r,rid)
        snap,_,extra=mitre.capture(c)
        require(snap==e['main_snapshot'] and digest(extra)==e['extra_acl_digest'],'Main checked state differs from T163/T164')


def check_spec(spec, title, version, paths):
    require(spec['info']['title']==title and spec['info']['version']==version and set(spec['paths'])==paths,'Unexpected API contract; do not enter credentials')


def wait_ready(proc, spec_reader, timeout=90):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        require(proc.poll() is None,'Owned API exited during startup; inspect --serve manually without logging in')
        if port_open(API_PORT):
            # Never ignore a wrong response/contract on an occupied port.
            spec_reader()
            require(proc.poll() is None,'Owned API exited after startup')
            return
        time.sleep(.25)
    raise RuntimeError('Owned API startup did not reach listener')


@contextmanager
def owned_server(spec_reader):
    assert_stopped()
    # Direct invocation: no shell, password, inherited stdin, port overrides, or external process discovery.
    proc=subprocess.Popen([sys.executable,str(ROOT/'cti14_main_runtime.py'),'--serve'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        wait_ready(proc,spec_reader)
        yield proc
    finally:
        # Terminate ONLY our own Popen child. On Windows this is an abrupt API-process stop.
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=10)
        # A different listener must never be killed.
        deadline=time.monotonic()+10
        while port_open(API_PORT) and time.monotonic()<deadline:
            time.sleep(.25)
        require(not port_open(API_PORT),'API port still occupied; no unrelated process will be stopped')


def get_token(result):
    token=result.get('access_token')
    require(isinstance(token,str) and re.fullmatch(r'[A-Za-z0-9_-]{43}',token) is not None and result.get('token_type')=='bearer' and result.get('expires_in')==1800,'Unexpected session contract')
    return token


def concurrent_reads(req, a, b, record, check_identity):
    # Bounded: three simultaneous requests, no load/stress testing.
    tasks=[('/auth/me',a),('/auth/access',b),('/stix/versions',b)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        fs=[pool.submit(req,'GET',path,200,token) for path,token in tasks]
        me,access,listing=[f.result() for f in fs]
    check_identity(me,access,record)
    require(listing['count']==1 and len(listing['items'])==1 and listing['items'][0]['version_id']==26705,'Concurrent read visibility differs')


def first_cycle(req,record,password,check_identity):
    wrong=secrets.token_urlsafe(32)
    while wrong==password:wrong=secrets.token_urlsafe(32)
    def login(pw,status):return req('POST','/auth/login',status,body={'email':record.email,'password':pw})
    start=time.monotonic()
    login(wrong,401)
    a=get_token(login(password,200));b=get_token(login(password,200))
    require(a!=b,'Independent login returned duplicate token')
    require(time.monotonic()-start<60,'Login window elapsed; limit result cannot be proved')
    login(wrong,429)
    print('T165B PASS - invalid password denied, two distinct sessions, fourth same-account attempt rate limited',flush=True)
    concurrent_reads(req,a,b,record,check_identity)
    require(req('POST','/auth/logout',200,a)['status']=='logged_out','First logout failed')
    req('GET','/auth/me',401,a);req('GET','/stix/versions',401,a)
    check_identity(req('GET','/auth/me',200,b),req('GET','/auth/access',200,b),record)
    print('T165C PASS - three parallel reads, independent sessions; logout A did not revoke B',flush=True)
    return b


def second_cycle(req,record,password,old,check_identity):
    for path in ('/auth/me','/auth/access','/stix/versions','/monitoring/health'):
        req('GET',path,401,old)
    new=get_token(req('POST','/auth/login',200,body={'email':record.email,'password':password}))
    require(new!=old,'Restart reused session token')
    check_identity(req('GET','/auth/me',200,new),req('GET','/auth/access',200,new),record)
    require(req('GET','/stix/versions',200,new)['count']==1,'Recovery changed visibility')
    require(req('GET','/stix/mitre',200,new)['matrices']==[],'MITRE not inactive after recovery')
    require(req('POST','/auth/logout',200,new)['status']=='logged_out','Recovery logout failed')
    req('GET','/auth/me',401,new)
    print('T165E PASS - old token denied after restart; fresh login recovered, visibility preserved and logout verified',flush=True)


def main():
    import cti14_main_runtime as rt
    import cti14_main_cutover as cut
    import cti14_hba_scope as hba
    ctx=rt.context();out,_,_,_,e,loader=ctx
    marker=out/'stage15_runtime_e2e_accepted.json'
    require(not marker.exists(),'T165 already accepted; do not repeat')
    assert_stopped()
    check_receipt(hba.read_json(out/'main_local_runtime_accepted.json'),hba.read_json(out/'main_tcp_accepted.json'),e,rt.RUN_ID,rt.VERSION,rt.UI_CHECKS)
    require(input('Type PROVE-E2E-RUNTIME-15 (local API process test, no SQL changes): ').strip()=='PROVE-E2E-RUNTIME-15','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    admin=getpass.getpass('MAIN postgres password (read only): ')
    check_main(ctx,admin)
    print('T165A PASS - T164 acceptance chain, stopped listeners, exact main and HBA baseline',flush=True)
    def spec():check_spec(rt.request(API_PORT,'GET','/openapi.json',200,cache=False),rt.TITLE,rt.VERSION,rt.PATHS)
    def req(method,path,status,token=None,body=None):return rt.request(API_PORT,method,'/api/v1'+path,status,token,body)
    record=loader()[0]
    try:
        with owned_server(spec):
            req('GET','/auth/me',401)
            apppw=getpass.getpass('Application password (NOT postgres): ')
            old=first_cycle(req,record,apppw,rt.proof_identity)
        require(not port_open(API_PORT),'Outage not observed')
        print('T165D PASS - owned API process stopped; TCP listener unavailable (database kept running)',flush=True)
        with owned_server(spec):
            second_cycle(req,record,apppw,old,rt.proof_identity)
        del apppw,old
    finally:
        # No receipt on a failed proof, even if this read-only recheck succeeds.
        check_main(ctx,admin)
        print('T165F PASS - both listeners stopped; exact main snapshot, actor, HBA and inactive MITRE rechecked',flush=True)
    cut.write_new(marker,{'scope':SCOPE,'run_id':rt.RUN_ID,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256'],'main_snapshot':e['main_snapshot'],'extra_acl_digest':e['extra_acl_digest'],'api_version':rt.VERSION})
    print('STAGE 15 LOCAL RUNTIME LIFECYCLE VERIFIED - PIPELINE AND FINAL SYSTEM ACCEPTANCE PENDING',flush=True)


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',str(exc) if type(exc) is RuntimeError else type(exc).__name__)
        print('Stop; preserve private records. Do not repeat migration/enrollment or send passwords, tokens or vault.')
        raise SystemExit(1) from None
