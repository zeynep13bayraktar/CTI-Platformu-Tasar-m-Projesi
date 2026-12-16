"""Stage 10: disposable clone, governed positive HTTP and manual browser acceptance.
Run from backend root with the existing venv. Never use production.
"""
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import warnings
from functools import partial
from types import FunctionType
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener, HTTPRedirectHandler

SOURCE = 'cti_api_dev'
HOST, PORT, HTTP_PORT = '127.0.0.1', 55432, 8003
PREFIX = 'cti10gov_test_'
DEMO, ANALYST, FOREIGN, ORG2 = 1, 900000000441, 900000000442, 900000000441
USERS = {DEMO:('demo@example.invalid',1,'cti_api_demo_login'), ANALYST:('analyst@example.invalid',1,'cti_api_analyst_dev'), FOREIGN:('foreign@example.invalid',ORG2,'cti_api_foreign_dev')}
LIST='/api/v1/stix/versions'; SEARCH='/api/v1/stix/search'; ACCESS='/api/v1/auth/access'; ME='/api/v1/auth/me'; LOGIN='/api/v1/auth/login'; LOGOUT='/api/v1/auth/logout'; PROBE='/api/v1/dev/actor-check'
MARKER='CTI10 governance disposable test'
TITLE='CTI 10 governance clone only '
PIPELINE_ORIGINAL_BODY = "BEGIN\n IF current_database()<>'cti_api_dev' OR current_setting('port')<>'55432' OR TG_TABLE_SCHEMA<>'cti'\n OR TG_LEVEL<>'STATEMENT' OR TG_TABLE_NAME NOT IN ('users','organizations','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles','roles','permissions','role_permissions','v2_groups','v2_group_users','v2_group_roles','v2_privileged_requests')\n THEN RAISE EXCEPTION 'Unexpected pipeline invalidation context'; END IF;\n LOCK TABLE cti.pipeline_read_grants_dev IN SHARE ROW EXCLUSIVE MODE;\n WITH removed AS (DELETE FROM cti.pipeline_read_grants_dev RETURNING *)\n INSERT INTO cti.pipeline_grant_events_dev(user_id,organization_id,db_role_oid,expires_at,action,reason)\n SELECT user_id,organization_id,db_role_oid,expires_at,'iam_invalidate',TG_TABLE_NAME||':'||TG_OP FROM removed;\n RETURN NULL;\nEND"
PIPELINE_DB_GUARD = "current_database()<>'cti_api_dev'"
STEP = 'startup / port availability'

def step(name):
    global STEP
    STEP=name
    print('STEP - '+name,flush=True)



def require(ok, code):
    if not ok: raise RuntimeError(code)


def valid_clone(name):
    return isinstance(name,str) and re.fullmatch(PREFIX+r'[0-9a-f]{16}',name) is not None


def environment_guard():
    require(os.name=='nt','Windows development environment required')
    require(not any(k.upper().startswith('PG') for k in os.environ),'unexpected PG environment configuration')
    require(bool(os.environ.get('LOCALAPPDATA')),'LOCALAPPDATA missing')


def connect(db,password):
    import psycopg
    return psycopg.connect(host=HOST,hostaddr=HOST,port=PORT,dbname=db,user='postgres',password=password,
        autocommit=True,connect_timeout=8,application_name='cti10gov_test_admin',
        options=r'-c statement_timeout=120000 -c lock_timeout=5000 -c default_transaction_isolation=read\ committed -c TimeZone=UTC')


def guard(conn,db):
    row=conn.execute("SELECT current_database(),current_setting('port'),session_user,current_user,host(inet_server_addr()),current_setting('data_directory'),current_setting('transaction_isolation')").fetchone()
    require(row[:5]==(db,str(PORT),'postgres','postgres',HOST) and row[6]=='read committed','wrong admin connection')
    expected=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_api_dev'/'cluster_api'
    require(os.path.normcase(os.path.realpath(row[5]))==os.path.normcase(os.path.realpath(expected)),'wrong development cluster data directory')


def snapshot(conn):
    # Read-only transaction: stable snapshot, no changes to source database.
    tables=('stix_objects','stix_object_versions','object_access_policies','object_markings','organization_object_grants','marking_share_rules','audit_logs','v2_mitre_review_events_dev','v2_org_memberships','v2_org_user_roles','v2_groups','v2_group_users','v2_group_roles','v2_privileged_requests','v2_authority_proposals','v2_authority_custodians','v2_db_actor_bindings','users','organizations','v2_privileged_authorities','v2_marking_clearances','v2_mitre_local_read_dev')
    extra=('object_access_policies','data_sources','taxii_api_roots','taxii_collections','taxii_collection_objects','collection_permissions','taxii_release_decisions','taxii_peers','taxii_sync_state','pipeline_read_grants_dev','pipeline_grant_events_dev','roles','permissions','role_permissions')
    tables=tuple(dict.fromkeys(tables+extra))
    hashed=tuple(dict.fromkeys(tables[4:6]+tables[8:]+extra))
    with conn.transaction():
        conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        out={t:conn.execute('SELECT count(*) FROM cti.'+t).fetchone()[0] for t in tables}
        for t in hashed:
            out[t+'_hash']=conn.execute("SELECT md5(coalesce(string_agg(row_to_json(x)::text,E'\\n' ORDER BY row_to_json(x)::text COLLATE \"C\"),'')) FROM cti."+t+' x').fetchone()[0]
        out['pipeline_invalidator_hash']=conn.execute("SELECT md5(pg_get_functiondef(p.oid)||'|'||p.proowner::text||'|'||coalesce(p.proacl::text,'')) FROM pg_proc p WHERE p.oid='cti.pipeline_invalidate_dev()'::regprocedure").fetchone()
        out['gate']=conn.execute('SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton').fetchone()
    return out


def baseline(conn):
    guard(conn,SOURCE)
    require(conn.execute("SELECT to_regprocedure('cti.v2_auth_self_access_dev()') IS NOT NULL").fetchone()[0], 'missing access migration')
    for uid,(email,org,role) in USERS.items():
        row=conn.execute('''SELECT u.organization_id, lower(btrim(u.email)), b.db_role, b.db_role_oid=r.oid,
          u.is_active AND NOT u.v2_offboarded AND b.enabled AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication),
          cti.v2_has_permission(u.id,u.organization_id,'stix.object.read')
          FROM cti.users u JOIN cti.v2_db_actor_bindings b ON b.user_id=u.id JOIN pg_roles r ON r.rolname=b.db_role WHERE u.id=%s''',(uid,)).fetchall()
        require(row==[(org,email,role,True,True,True)],'unexpected actor baseline')
        require(conn.execute('SELECT organization_id FROM cti.v2_org_memberships WHERE user_id=%s',(uid,)).fetchall()==[(org,)],'unexpected secondary membership')
    snap=snapshot(conn)
    require(snap['gate'] is not None and snap['gate'][0] is not None,'unexpected source gate')
    require(all(snap[t]==0 for t in ('v2_privileged_requests','v2_privileged_authorities','organization_object_grants','taxii_api_roots','taxii_collections','taxii_collection_objects','collection_permissions','taxii_release_decisions','taxii_peers','taxii_sync_state','pipeline_read_grants_dev')),'expected clean governance baseline')
    require(conn.execute("SELECT count(*)=31796 AND bool_and(owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed AND (embargo_until IS NULL OR embargo_until<=statement_timestamp())) FROM cti.object_access_policies").fetchone()==(True,), 'policy baseline changed')
    require(conn.execute("SELECT to_regprocedure('cti.sharing_governance_summary_dev()') IS NOT NULL").fetchone()==(True,), 'missing governance summary')
    gate=conn.execute('SELECT active,valid_until,active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()
    print('Source MITRE gate: active=%s; valid_until=%s; currently_valid=%s'%gate,flush=True)
    return snap


def assert_clone(conn,name):
    require(valid_clone(name),'invalid clone name')
    guard(conn,name)
    require(conn.execute("SELECT shobj_description(oid,'pg_database') FROM pg_database WHERE datname=current_database()").fetchone()==(MARKER,), 'clone marker missing')



def clone_pipeline_body(body, name):
    require(valid_clone(name),'invalid clone name for pipeline guard')
    require(body.strip()==PIPELINE_ORIGINAL_BODY,'pipeline invalidator body differs from verified stage 9; refuse alteration')
    require(body.count(PIPELINE_DB_GUARD)==1,'unexpected pipeline database guard')
    # Exact generated name, not prefix matching, and only a single comparison changes.
    return body.replace(PIPELINE_DB_GUARD, "current_database()<>'"+name+"'",1)


def pipeline_meta(conn):
    return conn.execute("""SELECT p.prosrc,p.proowner::regrole::text,p.prosecdef,p.provolatile,p.proconfig,
      p.proacl::text,p.proisstrict,p.proleakproof,p.proparallel,l.lanname,p.prorettype::regtype::text
      FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
      WHERE p.oid='cti.pipeline_invalidate_dev()'::regprocedure""").fetchone()


def prepare_clone_invalidator(conn,name):
    from psycopg import sql, Error
    step('J100A verify original clone trigger guard')
    with conn.transaction():
        assert_clone(conn,name)
        before=pipeline_meta(conn)
        require(before is not None,'pipeline invalidator missing')
        replacement=clone_pipeline_body(before[0],name)
        require(before[1:4]==('postgres',True,'v') and set(before[4] or [])=={'search_path=pg_catalog, cti, pg_temp','row_security=on'} and before[6:]==(False,False,'u','plpgsql','trigger'),'unexpected pipeline invalidator attributes')
        expected_tables={'users','organizations','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles','roles','permissions','role_permissions','v2_groups','v2_group_users','v2_group_roles','v2_privileged_requests'}
        triggers=conn.execute("""SELECT c.relname,t.tgenabled,t.tgtype FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND t.tgfoid='cti.pipeline_invalidate_dev()'::regprocedure AND NOT t.tgisinternal""").fetchall()
        require(len(triggers)==12 and {t[0] for t in triggers}==expected_tables and all(t[1:] == ('O',60) for t in triggers),'unexpected pipeline trigger bindings')
        for _,_,role in USERS.values():
            require(conn.execute("SELECT has_function_privilege(%s,'cti.pipeline_invalidate_dev()','EXECUTE')",(role,)).fetchone()==(False,),'unexpected pipeline function ACL')
        # Reproduce the mismatch in a savepoint, with no rows touched.
        try:
            with conn.transaction():
                conn.execute('UPDATE cti.v2_org_memberships SET enabled=enabled WHERE false')
        except Error as exc:
            if exc.sqlstate!='P0001' or exc.diag.message_primary!='Unexpected pipeline invalidation context':
                raise
            print('J100A CONFIRMED - original stage 9 clone-name guard rejects IAM statement (P0001)',flush=True)
        else:
            raise RuntimeError('expected original clone-name guard rejection not reproduced; refuse alteration')
        step('J100A adapt exact database name in disposable clone')
        assert_clone(conn,name)
        conn.execute(sql.SQL("CREATE OR REPLACE FUNCTION cti.pipeline_invalidate_dev() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path TO 'pg_catalog','cti','pg_temp' SET row_security TO 'on' AS {} ").format(sql.Literal(replacement)))
        after=pipeline_meta(conn)
        require(after[0]==replacement and after[1:]==before[1:],'pipeline replacement changed unexpected attributes or ACL')
        require(conn.execute('UPDATE cti.v2_org_memberships SET enabled=enabled WHERE false').rowcount==0,'unexpected row mutation')
        require(conn.execute('SELECT count(*) FROM cti.pipeline_read_grants_dev').fetchone()==(0,),'unexpected clone pipeline grants')
    print('J100A PASS - exact clone guard adapted; all twelve triggers and ACL retained',flush=True)


def mutate(conn,name,fn):
    with conn.transaction():
        assert_clone(conn,name)
        fn(conn)


def one(conn,sql,params=()):
    require(conn.execute(sql,params).rowcount==1,'unexpected mutation row count')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None


def request(method,path,token=None,data=None):
    headers={'Content-Type':'application/json'}
    if token is not None: headers['Authorization']='Bearer '+token
    req=Request(f'http://{HOST}:{HTTP_PORT}'+path,data=json.dumps(data).encode() if data is not None else None,headers=headers,method=method)
    try:
        response=build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=60)
    except HTTPError as exc:
        response=exc
    with response:
        return response.code,json.loads(response.read()),response.headers.get('Cache-Control')


def call(method,path,token=None,expected=200,data=None):
    code,body,cache=request(method,path,token,data)
    require(code==expected and cache=='no-store',f'HTTP {path.split("?")[0]} expected {expected}, got {code}')
    return body



SUMMARY='/api/v1/data/sharing/summary'
EXPECTED={'organization_id':1,'sharing':{'policies':31796,'private':31796,'organization':0,'shared':0,'public':0,'redistribution_allowed':0,'embargoed':0,'object_grants':0,'read_grants_in_window':0,'redistribution_grants_in_window':0,'collection_permissions':0},'approvals':{'decisions':0,'pending':0,'approved':0,'denied':0,'revoked':0,'approved_in_window':0}}

def confirm(prompt,word):
    require(input(prompt).strip()==word,'manual checkpoint not confirmed; aborting clone')

def as_actor(c,role,statement,params=()):
    from psycopg import sql
    require(role in {x[2] for x in USERS.values()},'unknown actor role')
    c.execute(sql.SQL('SET LOCAL SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
    require(c.execute('SELECT cti.v2_actor_id()').fetchone()==(next(k for k,v in USERS.items() if v[2]==role),),'actor mismatch')
    result=c.execute(statement,params).fetchone()
    c.execute('RESET SESSION AUTHORIZATION')
    return result

def grant(c,name):
    assert_clone(c,name)
    step('J102 seed Foreign secondary membership')
    one(c,"INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled,expires_at) VALUES (%s,1,true,clock_timestamp()+interval '1 hour')",(FOREIGN,))
    step('J102 seed temporary authority rows')
    for uid,req,app,rev in ((DEMO,True,False,False),(FOREIGN,False,True,True)):
        one(c,"INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES (%s,1,%s,%s,%s,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')",(uid,req,app,rev))
    role=c.execute("SELECT id FROM cti.roles WHERE name='CTI v2 Org Administrator' AND v2_custom_org IS NULL AND NOT v2_custom_retired").fetchall()
    require(len(role)==1,'unexpected administrator role')
    step('J102 Demo request RPC')
    rid=as_actor(c,USERS[DEMO][2],"SELECT cti.v2_request_privileged_role(1,%s,%s,clock_timestamp()+interval '30 minutes','Clone-only positive summary acceptance',gen_random_uuid())",(ANALYST,role[0][0]))[0]
    step('J102 Foreign approval RPC')
    as_actor(c,USERS[FOREIGN][2],"SELECT cti.v2_decide_privileged_role(%s,'approve','Clone-only positive summary acceptance',gen_random_uuid())",(rid,))
    require(c.execute("SELECT status,requested_by,target_user,approved_by FROM cti.v2_privileged_requests WHERE id=%s",(rid,)).fetchone()==('approved',DEMO,ANALYST,FOREIGN),'approval identity mismatch')
    return rid

def revoke(c,name,rid):
    assert_clone(c,name)
    as_actor(c,USERS[FOREIGN][2],"SELECT cti.v2_decide_privileged_role(%s,'revoke','Clone-only positive summary acceptance complete',gen_random_uuid())",(rid,))
    require(c.execute('SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(rid,)).fetchone()==('revoked',),'revoke failed')
    require(c.execute("SELECT action,actor_user_id FROM cti.audit_logs WHERE target_type='privileged_request' AND target_id=%s AND event_status='success' ORDER BY action",(str(rid),)).fetchall()==[('iam.privileged.approve',FOREIGN),('iam.privileged.request',DEMO),('iam.privileged.revoke',FOREIGN)],'governance audit mismatch')

def run_checks(conn,name,passwords):
    tokens={}
    try:
        for uid,(email,org,_) in USERS.items():
            issued=call('POST',LOGIN,data={'email':email,'password':passwords.pop(uid)})
            tokens[uid]=issued['access_token']
            require(call('GET',ME,tokens[uid])['user_id']==uid,'HTTP identity mismatch')
            call('GET',SUMMARY,tokens[uid],403)
        print('J101 PASS - three baseline actors denied',flush=True)
        print('Browser: login as Analyst at localhost:5173, ensure governance menus are absent.',flush=True)
        confirm('Keep browser session open. Type BASELINE-PASS: ','BASELINE-PASS')
        with conn.transaction(): rid=grant(conn,name)
        step('J102 authorized HTTP checks')
        t=tokens[ANALYST]
        require(call('GET',SUMMARY,t)==EXPECTED,'unexpected authorized aggregate')
        require(call('GET',SUMMARY+'?organization_id=900000000441&user_id=1',t)==EXPECTED,'caller override altered scope')
        perms=call('GET',ACCESS,t)['effective_permissions']
        require({'stix.object.share','taxii.export.approve'}<=set(perms),'access profile did not refresh')
        for uid in (DEMO,FOREIGN): call('GET',SUMMARY,tokens[uid],403)
        print('J102 PASS - three-actor approval; same token exact own counts; other actors denied',flush=True)
        print('Browser: refresh access profile (or allow its regular 60-second refresh). Open both governance pages. 31796 private, all other sharing counters 0; all approval counters 0. No mutation or export controls. Keep the Analyst session open.',flush=True)
        confirm('If both live pages correct, type UI-PASS: ','UI-PASS')
        require(call('GET',SUMMARY,t)==EXPECTED,'grant or session expired before revoke test')
        step('J103 revoke RPC')
        with conn.transaction(): revoke(conn,name,rid)
        step('J103 revoked HTTP checks')
        call('GET',SUMMARY,t,403)
        require(not ({'stix.object.share','taxii.export.approve'} & set(call('GET',ACCESS,t)['effective_permissions'])),'revoked permissions still returned')
        require(call('GET',ME,t)['user_id']==ANALYST,'normal session lost')
        for uid in (DEMO,FOREIGN): call('GET',SUMMARY,tokens[uid],403)
        print('J103 PASS - same token denied after revoke; normal identity retained',flush=True)
        print('Browser: refresh governance page / access profile, ensure old counters are cleared, menus disappear (profile refresh up to 60s), normal TAXII and sources remain. Do not sign out until checked.',flush=True)
        confirm('If revoke UI correct, type REVOKE-PASS: ','REVOKE-PASS')
        for t in tokens.values():
            call('POST',LOGOUT,t); call('GET',SUMMARY,t,401)
        print('J104 PASS - manual browser checkpoints confirmed; API sessions revoked',flush=True)
    finally:
        for t in tokens.values():
            try: request('POST',LOGOUT,t)
            except Exception: pass
        passwords.clear()

def serve(name):
    # This process alone changes module-local DB constants; DPAPI context remains SOURCE.
    environment_guard(); require(valid_clone(name),'invalid clone name')
    from api import auth_users_dev as users, auth_http_hardened_dev as hardened, actor_db_dev as actor
    from api.auth_verify_dev import authenticate
    from api.sharing_governance_dev import create_app
    import uvicorn
    require(users.DB==hardened.DB==actor.DB==SOURCE and users.PORT==hardened.PORT==actor.PORT==PORT,'unexpected source configuration')
    # Reuse the exact original check_actor code, with a separate globals mapping.
    # The original auth_users_dev.DB (DPAPI envelope validation) is never changed.
    original=users.check_actor
    bound=FunctionType(original.__code__,{**original.__globals__,'DB':name},original.__name__,original.__defaults__,original.__closure__)
    hardened.DB=name; actor.DB=name
    app=create_app(verify=partial(authenticate,actor_check=bound),validate=hardened.revalidate,connection=actor.actor_connection)
    app.title=TITLE+name
    uvicorn.run(app,host=HOST,port=HTTP_PORT,workers=1,access_log=False,log_level='warning')


def wait_server(process,name):
    deadline=time.monotonic()+35
    while time.monotonic()<deadline:
        require(process.poll() is None,'clone API exited before ready')
        try: status,spec,_=request('GET','/openapi.json')
        except (OSError,ValueError): time.sleep(.25); continue
        require(status==200 and spec['info']['title']==TITLE+name and len(spec['paths'])==15 and set(spec['paths'][SUMMARY])=={'get'},'wrong API on port 8003')
        return
    raise RuntimeError('clone API startup timeout')

def preflight_credentials(passwords, *, verify=None, validate=None):
    # Source only, existing read-only checks; do not create a session or alter the vault.
    from api.auth_verify_dev import authenticate, InvalidCredentials, AuthenticationUnavailable, Principal
    from api.auth_sessions_dev import InvalidSession
    from api.auth_http_hardened_dev import revalidate
    verify = authenticate if verify is None else verify
    validate = revalidate if validate is None else validate
    for uid,(email,org,role) in USERS.items():
        try:
            principal=verify(email,passwords[uid])
        except InvalidCredentials:
            raise RuntimeError(f'PRECHECK user={uid}: application credentials rejected; verify application password locally') from None
        except AuthenticationUnavailable:
            raise RuntimeError(f'PRECHECK user={uid}: credential store or database actor unavailable') from None
        except Exception:
            raise RuntimeError(f'PRECHECK user={uid}: authentication check unavailable') from None
        require(isinstance(principal,Principal) and (principal.user_id,principal.organization_id,principal.email,principal.db_role)==(uid,org,email,role),f'PRECHECK user={uid}: principal mismatch')
        try:
            validate(principal)
        except InvalidSession:
            raise RuntimeError(f'PRECHECK user={uid}: current database profile rejected') from None
        except Exception:
            raise RuntimeError(f'PRECHECK user={uid}: current database profile unavailable') from None
        print(f'PRECHECK PASS - user={uid}; source credentials, actor and profile verified',flush=True)



def main():
    from psycopg import sql
    environment_guard(); warnings.simplefilter('error',getpass.GetPassWarning)
    with socket.socket() as sock: sock.bind((HOST,HTTP_PORT))
    confirm('Clone only: temporary privileged approval in disposable DB. Type CLONE-TEST: ','CLONE-TEST')
    admin=getpass.getpass('TEST PostgreSQL postgres password: ')
    passwords={uid:getpass.getpass('APPLICATION password for '+x[0]+': ') for uid,x in USERS.items()}
    name=PREFIX+secrets.token_hex(8); oid=None; process=None; created=False; before=None
    try:
        with connect(SOURCE,admin) as source: before=baseline(source)
        preflight_credentials(passwords)
        with connect('postgres',admin) as maintenance:
            guard(maintenance,'postgres')
            require(maintenance.execute('SELECT count(*) FROM pg_stat_activity WHERE datname=%s',(SOURCE,)).fetchone()==(0,), 'close all connections to cti_api_dev (including pgAdmin query tabs)')
            require(maintenance.execute('SELECT count(*) FROM pg_database WHERE datname=%s',(name,)).fetchone()==(0,), 'clone name collision')
            print('Creating disposable clone: '+name,flush=True)
            maintenance.execute(sql.SQL('CREATE DATABASE {} WITH TEMPLATE {} OWNER postgres ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(SOURCE)))
            created=True
            oid=maintenance.execute('SELECT oid FROM pg_database WHERE datname=%s',(name,)).fetchone()[0]
            maintenance.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal(MARKER)))
            maintenance.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
            for _,_,role in USERS.values(): maintenance.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(name),sql.Identifier(role)))
            maintenance.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
        print('J100 PASS - disposable clone created: '+name,flush=True)
        with connect(name,admin) as clone:
            assert_clone(clone,name); require(snapshot(clone)==before,'clone baseline mismatch')
            prepare_clone_invalidator(clone,name)
            step('J101 clone API startup and baseline')
            process=subprocess.Popen([sys.executable,'-m','api.verify_governance_positive_dev','--serve',name],stdout=subprocess.DEVNULL,stderr=None)
            wait_server(process,name)
            run_checks(clone,name,passwords)
            require(clone.execute("SELECT count(*) FROM cti.v2_privileged_requests WHERE status='approved'").fetchone()==(0,), 'active privileged request remains in clone')
            require(clone.execute('SELECT count(*) FROM cti.taxii_release_decisions').fetchone()==(0,), 'unexpected publication decision')
    finally:
        passwords.clear()
        if process is not None:
            process.terminate()
            try: process.wait(timeout=15)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=10)
        if created:
            try:
                with connect('postgres',admin) as maintenance:
                    guard(maintenance,'postgres')
                    require(maintenance.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,MARKER), 'clone identity mismatch; refuse drop')
                    maintenance.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                print('J105 PASS - disposable clone removed: '+name,flush=True)
            except Exception:
                print('CLEANUP INCOMPLETE - inspect clone only: '+name,flush=True)
                raise RuntimeError('clone cleanup failed; do not drop source') from None
        if before is not None:
            # Verify source even if credential preflight or clone tests fail.
            with connect(SOURCE,admin) as source:
                guard(source,SOURCE); require(snapshot(source)==before,'source baseline changed')
                gate=source.execute('SELECT active,valid_until,active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()
                print('Source MITRE gate after: active=%s; valid_until=%s; currently_valid=%s'%gate,flush=True)
            print('J106 PASS - source counts, IAM/grant hashes and MITRE gate unchanged',flush=True)
    print('STAGE 10 GOVERNANCE POSITIVE HTTP AND UI VERIFIED - CLONE REMOVED; NO EXPORT',flush=True)


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--serve': serve(sys.argv[2])
        else:
            require(len(sys.argv)==1,'unexpected arguments'); main()
    except (Exception,KeyboardInterrupt) as exc:
        # Never dump SQL, bind values, credentials, full traceback or arbitrary DB messages.
        print('FAIL STEP:',STEP,flush=True)
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '',flush=True)
        state=getattr(exc,'sqlstate',None)
        if isinstance(state,str) and re.fullmatch(r'[A-Z0-9]{5}',state):
            print('SQLSTATE:',state,flush=True)
            primary=getattr(getattr(exc,'diag',None),'message_primary',None)
            safe={'Unexpected pipeline invalidation context','Privileged request denied','Privileged decision denied','Privileged approval denied','Privileged revocation denied','Privileged assignment already exists','Lifecycle maintenance busy or unsupported isolation','Governance RLS required'}
            if primary in safe: print('DB MESSAGE:',primary,flush=True)
        if isinstance(exc,OSError):
            print('OS ERROR CODE:',getattr(exc,'winerror',None) or exc.errno,flush=True)
        raise SystemExit(1) from None
