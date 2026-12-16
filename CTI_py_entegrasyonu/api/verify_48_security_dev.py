"""4.8: disposable database clone, real loopback HTTP, no source writes.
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
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from types import FunctionType
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, ProxyHandler, build_opener, HTTPRedirectHandler

SOURCE = 'cti_api_dev'
HOST, PORT, HTTP_PORT = '127.0.0.1', 55432, 8004
PREFIX = 'cti48_test_'
A, B = 900000000478, 900000000479
SID = {A:'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7301', B:'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7302'}
DEMO, ANALYST, FOREIGN, ORG2 = 1, 900000000441, 900000000442, 900000000441
USERS = {DEMO:('demo@example.invalid',1,'cti_api_demo_login'), ANALYST:('analyst@example.invalid',1,'cti_api_analyst_dev'), FOREIGN:('foreign@example.invalid',ORG2,'cti_api_foreign_dev')}
LIST='/api/v1/stix/versions'; SEARCH='/api/v1/stix/search'; ACCESS='/api/v1/auth/access'; ME='/api/v1/auth/me'; LOGIN='/api/v1/auth/login'; LOGOUT='/api/v1/auth/logout'; PROBE='/api/v1/dev/actor-check'
MARKER='CTI48 disposable security fixture'
TITLE='CTI 4.8 clone only '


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
        autocommit=True,connect_timeout=8,application_name='cti48_test_admin',
        options=r'-c statement_timeout=120000 -c lock_timeout=5000 -c default_transaction_isolation=read\ committed -c TimeZone=UTC')


def guard(conn,db):
    row=conn.execute("SELECT current_database(),current_setting('port'),session_user,current_user,host(inet_server_addr()),current_setting('data_directory'),current_setting('transaction_isolation')").fetchone()
    require(row[:5]==(db,str(PORT),'postgres','postgres',HOST) and row[6]=='read committed','wrong admin connection')
    expected=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_api_dev'/'cluster_api'
    require(os.path.normcase(os.path.realpath(row[5]))==os.path.normcase(os.path.realpath(expected)),'wrong development cluster data directory')


def snapshot(conn):
    # Read-only transaction: stable snapshot, no changes to source database.
    tables=('stix_objects','stix_object_versions','object_access_policies','object_markings','organization_object_grants','marking_share_rules','audit_logs','v2_mitre_review_events_dev','v2_org_memberships','v2_org_user_roles','v2_groups','v2_group_users','v2_group_roles','v2_privileged_requests','v2_authority_proposals','v2_authority_custodians','v2_db_actor_bindings','users','organizations','v2_privileged_authorities','v2_marking_clearances','v2_mitre_local_read_dev')
    hashed=tables[4:6]+tables[8:]
    with conn.transaction():
        conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        out={t:conn.execute('SELECT count(*) FROM cti.'+t).fetchone()[0] for t in tables}
        for t in hashed:
            out[t+'_hash']=conn.execute("SELECT md5(coalesce(string_agg(row_to_json(x)::text,E'\\n' ORDER BY row_to_json(x)::text COLLATE \"C\"),'')) FROM cti."+t+' x').fetchone()[0]
        out['gate']=conn.execute('SELECT md5(row_to_json(g)::text) FROM cti.v2_mitre_review_gate_dev g WHERE singleton').fetchone()
        out['fixtures']=conn.execute('SELECT count(*) FROM cti.stix_object_versions WHERE version_id IN (%s,%s) OR stix_id IN (%s,%s)',(A,B,SID[A],SID[B])).fetchone()[0]
        out['objects_fixture']=conn.execute('SELECT count(*) FROM cti.stix_objects WHERE stix_id IN (%s,%s)',(SID[A],SID[B])).fetchone()[0]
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
    require(snap['fixtures']==snap['objects_fixture']==0 and snap['gate'] is not None and snap['gate'][0] is not None,'unexpected source fixture/gate')
    gate=conn.execute('SELECT active,valid_until,active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()
    print('Source MITRE gate: active=%s; valid_until=%s; currently_valid=%s'%gate,flush=True)
    return snap


def assert_clone(conn,name):
    require(valid_clone(name),'invalid clone name')
    guard(conn,name)
    require(conn.execute("SELECT shobj_description(oid,'pg_database') FROM pg_database WHERE datname=current_database()").fetchone()==(MARKER,), 'clone marker missing')


def mutate(conn,name,fn):
    with conn.transaction():
        assert_clone(conn,name)
        fn(conn)


def one(conn,sql,params=()):
    require(conn.execute(sql,params).rowcount==1,'unexpected mutation row count')


def fixtures(conn):
    require(not conn.execute('SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE ingested_at>=clock_timestamp())').fetchone()[0],'future ingestion timestamps')
    for vid,org,label in ((A,1,'one'),(B,ORG2,'two')):
        sid=SID[vid]
        one(conn,'INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,\'identity\')',(sid,))
        payload={'id':sid,'type':'identity','spec_version':'2.1','created':'2026-01-01T00:00:00.000Z','modified':'2026-01-01T00:00:00.000Z','name':'CTI48FINAL synthetic organization '+label,'identity_class':'organization'}
        one(conn,"""INSERT INTO cti.stix_object_versions(version_id,stix_id,object_type,payload,stix_created,stix_modified,ingested_at) OVERRIDING SYSTEM VALUE VALUES(%s,%s,'identity',%s::jsonb,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',clock_timestamp())""",(vid,sid,json.dumps(payload)))
        one(conn,"INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'private',false)",(vid,org))
    require(conn.execute('SELECT active FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()==(False,), 'clone MITRE invalidation missing')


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


def check_actor(token,uid,expected,override=False):
    email,org,_=USERS[uid]
    require(call('GET',ME,token)=={'user_id':uid,'organization_id':org,'email':email,'authenticated':True},'me mismatch')
    profile=call('GET',ACCESS,token)
    require((profile['user_id'],profile['organization_id'],profile['email'])==(uid,org,email),'access profile mismatch')
    probe=call('GET',PROBE,token)
    require(probe['user_id']==uid and probe['organization_id']==org and probe['rls_active'] is True,'actor/RLS mismatch')
    suffix='&user_id=1&organization_id=1&db_role=cti_api_demo_login' if override else ''
    listing=call('GET',LIST+'?limit=100'+suffix,token)
    found=call('GET',SEARCH+'?'+urlencode({'q':'CTI48FINAL synthetic organization','object_type':'identity','limit':100})+suffix,token)
    require(listing['count']==len(listing['items']) and found['count']==len(found['items']),'response count mismatch')
    require({r['version_id'] for r in listing['items'] if r['version_id'] in SID}==expected,'list fixture isolation mismatch')
    require({r['version_id'] for r in found['items']}==expected and len(found['items'])==len(expected),'search fixture isolation mismatch')
    for vid in SID:
        detail=call('GET',LIST+'/'+str(vid)+('?'+suffix[1:] if suffix else ''),token,200 if vid in expected else 404)
        if vid in expected:
            require(detail['version_id']==vid and detail['stix_id']==SID[vid] and detail['payload']['id']==SID[vid] and detail['object_type']=='identity','detail mismatch')
        else: require(detail=={'detail':'STIX version not found'},'hidden detail mismatch')
    return profile


def reject_all(token):
    for path in (ME,ACCESS,PROBE,LIST,SEARCH,LIST+'/'+str(A)):
        require(call('GET',path,token,401)=={'detail':'Invalid credentials or session'},'nonuniform auth rejection')


def sql_denied(conn, statement, params=()):
    # Nested transaction (savepoint): if SQL unexpectedly succeeds, abort test.
    try:
        with conn.transaction():
            conn.execute(statement,params)
    except Exception as exc:
        require(getattr(exc,'sqlstate',None)=='42501','unexpected SQL denial state')
    else:
        raise RuntimeError('unauthorized SQL operation succeeded')


def management_denials(conn,name):
    from psycopg import sql
    role_id=conn.execute("SELECT id FROM cti.roles WHERE name='CTI v2 Org Administrator' AND v2_custom_org IS NULL AND NOT v2_custom_retired").fetchall()
    require(len(role_id)==1,'missing privileged role catalog entry')
    before=snapshot(conn)
    for uid,(_,org,role) in USERS.items():
        own,other,target=(B,1,DEMO) if uid==FOREIGN else (A,ORG2,ANALYST if uid==DEMO else DEMO)
        with conn.transaction():
            assert_clone(conn,name)
            conn.execute(sql.SQL('SET LOCAL SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
            require(conn.execute('SELECT cti.v2_actor_id()').fetchone()==(uid,),'management actor mismatch')
            for table in ('users','v2_db_actor_bindings','v2_mitre_local_read_dev','v2_mitre_review_gate_dev','v2_privileged_requests'):
                sql_denied(conn,'SELECT * FROM cti.'+table+' LIMIT 1')
            sql_denied(conn,'UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=%s',(own,))
            sql_denied(conn,"SELECT cti.v2_grant_org_read(%s,%s,NULL,'CTI48 unauthorized review',gen_random_uuid())",(own,other))
            sql_denied(conn,'SELECT cti.v2_revoke_org_grant(%s,%s,gen_random_uuid())',(own,other))
            sql_denied(conn,"SELECT cti.v2_request_privileged_role(%s,%s,%s,clock_timestamp()+interval '1 hour','CTI48 unauthorized request',gen_random_uuid())",(org,target,role_id[0][0]))
            sql_denied(conn,"SELECT cti.v2_decide_privileged_role(gen_random_uuid(),'approve','CTI48 unauthorized approval',gen_random_uuid())")
            conn.execute('RESET SESSION AUTHORIZATION')
    with conn.transaction():
        assert_clone(conn,name)
        # Even administrator-issued direct assignment must pass the approved-request trigger.
        sql_denied(conn,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,1,%s)',(DEMO,role_id[0][0]))
    require(snapshot(conn)==before,'denied management operations changed baseline')


def mitre_detail(conn,tokens):
    row=conn.execute('SELECT v.version_id,v.stix_id FROM cti.v2_mitre_local_read_dev m JOIN cti.stix_object_versions v USING(version_id) ORDER BY v.version_id LIMIT 1').fetchone()
    require(row is not None,'MITRE review manifest empty')
    vid,sid=row
    def check(expected):
        for uid in USERS:
            allow=expected and uid!=FOREIGN
            body=call('GET',LIST+'/'+str(vid),tokens[uid],200 if allow else 404)
            if allow: require(body['version_id']==vid and body['stix_id']==sid,'MITRE detail identity mismatch')
            else: require(body=={'detail':'STIX version not found'},'MITRE denial mismatch')
            found=call('GET',SEARCH+'?'+urlencode({'q':sid,'limit':100}),tokens[uid])
            # There may be more versions of this STIX object. The reviewed version must disappear.
            require(any(x['version_id']==vid for x in found['items'])==allow,'MITRE search mismatch')
    return check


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


def run_checks(conn,name,passwords):
    tokens={}
    def login(uid):
        try:
            issued=call('POST',LOGIN,data={'email':USERS[uid][0],'password':passwords[uid]})
        except RuntimeError as exc:
            raise RuntimeError(f'clone login user={uid}: {exc}') from None
        print(f'LOGIN PASS - clone user={uid}',flush=True)
        token=issued.get('access_token'); require(isinstance(token,str) and bool(token) and issued.get('token_type')=='bearer' and issued.get('expires_in')==1800,'invalid login contract'); return token
    private={DEMO:{A},ANALYST:{A},FOREIGN:{B}}
    def write(fn): mutate(conn,name,fn)
    try:
        for uid in USERS: tokens[uid]=login(uid)
        require(len(set(tokens.values()))==3,'token collision')
        for uid in USERS:
            for path in (ME,ACCESS,PROBE,LIST,SEARCH): call('GET',path,tokens[uid])
            for vid in (4,5,6): call('GET',LIST+'/'+str(vid),tokens[uid],404)
        print('R01 PASS - authenticated route coverage and policyless IDs hidden',flush=True)
        check=mitre_detail(conn,tokens)
        active=conn.execute('SELECT active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()[0]
        check(active)
        if active:
            # Expire only, never extend/approve. Clone only; preserve valid_until > reviewed_at.
            write(lambda c:one(c,"UPDATE cti.v2_mitre_review_gate_dev SET reviewed_at=least(reviewed_at,clock_timestamp()-interval '2 days'),valid_until=clock_timestamp()-interval '1 day' WHERE singleton AND active"))
            check(False)
            print('R02 PASS - live MITRE approval expired on existing tokens',flush=True)
        else:
            print('R02 PASS - existing inactive/expired MITRE approval denies access; live-to-expired transition not exercised',flush=True)
        write(fixtures)
        check(False)
        for uid in USERS: check_actor(tokens[uid],uid,private[uid])
        print('R03 PASS - review invalidation and unrelated private objects',flush=True)

        # Exercise the ordinary marking rule, not the special MITRE exception.
        mark=conn.execute("""SELECT r.marking_ref FROM cti.marking_share_rules r
            WHERE r.marking_kind='tlp' AND r.tlp_label='TLP:AMBER' AND NOT r.cross_org_allowed
            AND NOT EXISTS(SELECT 1 FROM cti.v2_marking_clearances c WHERE c.marking_ref=r.marking_ref AND c.user_id=%s AND c.organization_id=%s)
            ORDER BY r.marking_ref LIMIT 1""",(FOREIGN,ORG2)).fetchone()
        require(mark is not None,'no suitable TLP AMBER fixture rule')
        ref=mark[0]
        def marked(c):
            one(c,"UPDATE cti.stix_object_versions SET payload=payload||jsonb_build_object('object_marking_refs',jsonb_build_array(%s::text)) WHERE version_id=%s",(ref,B))
            one(c,'INSERT INTO cti.object_markings(version_id,marking_ref) VALUES(%s,%s)',(B,ref))
        write(marked)
        check_actor(tokens[FOREIGN],FOREIGN,set())
        write(lambda c:one(c,"INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref,expires_at) VALUES(%s,%s,%s,clock_timestamp()+interval '1 day')",(FOREIGN,ORG2,ref)))
        check_actor(tokens[FOREIGN],FOREIGN,{B})
        write(lambda c:one(c,"UPDATE cti.v2_marking_clearances SET expires_at=clock_timestamp()-interval '1 day' WHERE user_id=%s AND organization_id=%s AND marking_ref=%s",(FOREIGN,ORG2,ref)))
        check_actor(tokens[FOREIGN],FOREIGN,set())
        def unmark(c):
            one(c,'DELETE FROM cti.v2_marking_clearances WHERE user_id=%s AND organization_id=%s AND marking_ref=%s',(FOREIGN,ORG2,ref))
            one(c,'DELETE FROM cti.object_markings WHERE version_id=%s AND marking_ref=%s',(B,ref))
            one(c,"UPDATE cti.stix_object_versions SET payload=payload-'object_marking_refs' WHERE version_id=%s",(B,))
        write(unmark)
        for uid in USERS: check_actor(tokens[uid],uid,private[uid])
        print('R03b PASS - ordinary AMBER clearance granted/expired on existing token',flush=True)

        management_denials(conn,name)
        print('R04 PASS - direct access and unauthorized IAM/share operations denied',flush=True)
        # Data route first, not /me: proves independent DB identity validation.
        write(lambda c:one(c,'UPDATE cti.v2_org_memberships SET enabled=false WHERE user_id=%s AND organization_id=1 AND enabled',(ANALYST,)))
        call('GET',LIST,tokens[ANALYST],401); reject_all(tokens[ANALYST])
        for uid in (DEMO,FOREIGN): check_actor(tokens[uid],uid,private[uid])
        write(lambda c:one(c,'UPDATE cti.v2_org_memberships SET enabled=true WHERE user_id=%s AND organization_id=1 AND NOT enabled',(ANALYST,)))
        reject_all(tokens[ANALYST]); tokens[ANALYST]=login(ANALYST)
        check_actor(tokens[ANALYST],ANALYST,private[ANALYST])
        print('R05a PASS - primary membership revoked; old token dead; fresh login works',flush=True)
        # Retired actor binding is intentionally irreversible in the disposable clone.
        write(lambda c:one(c,'UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE user_id=%s AND db_role=%s AND enabled',(FOREIGN,USERS[FOREIGN][2])))
        call('GET',SEARCH,tokens[FOREIGN],401); reject_all(tokens[FOREIGN])
        body=call('POST',LOGIN,expected=503,data={'email':USERS[FOREIGN][0],'password':passwords[FOREIGN]})
        require(body=={'detail':'Authentication service unavailable'},'binding denial leaked details')
        for uid in (DEMO,ANALYST): check_actor(tokens[uid],uid,private[uid])
        print('R05b PASS - retired binding denies existing token and fresh login',flush=True)
        for _ in range(2):
            with ThreadPoolExecutor(max_workers=3) as pool:
                jobs=[pool.submit(check_actor,tokens[uid],uid,private[uid],True) for uid in (DEMO,ANALYST)]
                jobs.append(pool.submit(reject_all,tokens[FOREIGN]))
                for job in jobs: job.result()
        reject_all('invalid')
        for uid in (DEMO,ANALYST):
            call('POST',LOGOUT,tokens[uid]); reject_all(tokens[uid])
        print('R06 PASS - parallel live/revoked sessions and final logout',flush=True)
    finally:
        for token in tokens.values():
            try: request('POST',LOGOUT,token)
            except Exception: pass
        passwords.clear()


def serve(name):
    # This process alone changes module-local DB constants; DPAPI context remains SOURCE.
    environment_guard(); require(valid_clone(name),'invalid clone name')
    from api import auth_users_dev as users, auth_http_hardened_dev as hardened, actor_db_dev as actor
    from api.auth_verify_dev import authenticate
    from api.auth_access_actor_dev import create_app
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
    expected={LOGIN,ME,LOGOUT,ACCESS,PROBE,LIST,LIST+'/{version_id}',SEARCH}
    deadline=time.monotonic()+25
    while time.monotonic()<deadline:
        require(process.poll() is None,'clone API exited before ready')
        try: status,spec,_=request('GET','/openapi.json')
        except (OSError,ValueError): time.sleep(.25); continue
        require(status==200 and spec['info']['title']==TITLE+name and set(spec['paths'])==expected,'wrong test API on port 8004')
        return
    raise RuntimeError('clone API startup timeout')


def main():
    from psycopg import sql
    environment_guard(); warnings.simplefilter('error',getpass.GetPassWarning)
    with socket.socket() as sock: sock.bind((HOST,HTTP_PORT))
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
        print('R00 PASS - disposable clone created: '+name,flush=True)
        with connect(name,admin) as clone:
            assert_clone(clone,name); require(snapshot(clone)==before,'clone baseline mismatch')
            process=subprocess.Popen([sys.executable,'-m','api.verify_48_security_dev','--serve',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            wait_server(process,name)
            run_checks(clone,name,passwords)
            require(clone.execute('SELECT count(*) FROM cti.organization_object_grants WHERE version_id IN (%s,%s)',(A,B)).fetchone()==(0,), 'unexpected remaining fixture grant')
            require(clone.execute('SELECT count(*) FROM cti.object_access_policies WHERE version_id IN (%s,%s) AND redistribution_allowed',(A,B)).fetchone()==(0,), 'redistribution unexpectedly enabled')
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
                print('R07 PASS - disposable clone removed: '+name,flush=True)
            except Exception:
                print('CLEANUP INCOMPLETE - inspect clone only: '+name,flush=True)
                raise RuntimeError('clone cleanup failed; do not drop source') from None
        if before is not None:
            # Verify source even if credential preflight or clone tests fail.
            with connect(SOURCE,admin) as source:
                guard(source,SOURCE); require(snapshot(source)==before,'source baseline changed')
                gate=source.execute('SELECT active,valid_until,active AND valid_until>statement_timestamp() FROM cti.v2_mitre_review_gate_dev WHERE singleton').fetchone()
                print('Source MITRE gate after: active=%s; valid_until=%s; currently_valid=%s'%gate,flush=True)
            print('R08 PASS - source counts, IAM/grant hashes and MITRE gate unchanged',flush=True)
    print('4.8 SECURITY REGRESSION VERIFIED - DISPOSABLE CLONE REMOVED',flush=True)


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--serve': serve(sys.argv[2])
        else:
            require(len(sys.argv)==1,'unexpected arguments'); main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '',flush=True)
        raise SystemExit(1) from None
