"""T158: disposable clone, genuine TCP DB actors and ASGI HTTP contracts; no main writes."""
from __future__ import annotations
import getpass, json, os, secrets, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run, check_bootstrap
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID
from cti14_app_actor_proof import marker_check, connect, guard, actor, one, REQ, A, B, ORG2
from cti14_mitre_install import check_inactive, capture, setup, TABLES, SQL_HASHES
from cti_app_rehearsal.runtime import Runtime, valid_target, PREFIX
from api.auth_users_dev import Credential
from api.auth_verify_dev import derive

ROLES=('CTI v2 Org Administrator','CTI v2 IAM Manager','CTI v2 Audit Reader','CTI v2 Pipeline Reader')
GETS=['/auth/me','/auth/access','/dev/actor-check','/stix/versions','/stix/versions/26705','/stix/search','/stix/graph/26705','/stix/mitre','/stix/dashboard','/data/sources','/data/taxii/catalog','/data/pipeline','/data/sharing/summary','/admin/iam/summary','/monitoring/audit','/monitoring/health']
SUMMARY=['/data/pipeline','/data/sharing/summary','/admin/iam/summary','/monitoring/audit']

def response(client,method,path,status,token=None,body=None):
    headers={'Authorization':'Bearer '+token} if token else {}
    kw={'json':body} if body is not None else {}
    r=client.request(method,'/api/v1'+path,headers=headers,**kw)
    require(r.status_code==status,f'HTTP {method} {path}: expected {status}, got {r.status_code}')
    require(r.headers.get('cache-control')=='no-store','Missing no-store: '+path)
    return r.json()

def seed(c,cluster,name,roles):
    from psycopg import sql
    from api.provision_auth_fixtures_dev import scram_verifier
    guard(c,cluster,name); check_inactive(c)
    require(c.execute('SELECT count(*) FROM cti.users').fetchone()==(0,),'Unexpected existing users')
    require(c.execute('SELECT id FROM cti.organizations ORDER BY id').fetchall()==[(1,)],'Unexpected organizations')
    records=[]; passwords={}
    one(c,"INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES (%s,'T158 disposable only',true,false)",(ORG2,))
    for uid,org in ((REQ,1),(A,1),(B,ORG2)):
        role=roles[uid]; dbpw=secrets.token_urlsafe(40); apppw=secrets.token_urlsafe(40); salt=secrets.token_bytes(32); email=f'actor{uid}@example.invalid'
        # SCRAM verifier only in SQL; neither plaintext password is logged or written to disk.
        c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} VALID UNTIL {} INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(sql.Identifier(role),sql.Literal(scram_verifier(dbpw)),sql.Literal(c.execute("SELECT clock_timestamp()+interval '2 hours'").fetchone()[0].isoformat())))
        c.execute(sql.SQL('COMMENT ON ROLE {} IS {}').format(sql.Identifier(role),sql.Literal('CTI14 HTTP proof '+name)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(name),sql.Identifier(role)))
        oid=c.execute('SELECT oid FROM pg_roles WHERE rolname=%s',(role,)).fetchone()[0]
        one(c,'INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES (%s,%s,%s,%s,true)',(uid,org,email,'cti14-http-'+str(uid)))
        one(c,'INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) SELECT rolname,%s,true,oid FROM pg_roles WHERE rolname=%s',(uid,role))
        for o in (1,ORG2): one(c,'INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,%s,true)',(uid,o))
        if uid!=REQ: one(c,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(uid,org,'CTI v2 Analyst' if uid==A else 'CTI v2 Viewer'))
        records.append(Credential(uid,org,email,role,oid,salt.hex(),derive(apppw,salt),dbpw)); passwords[uid]=apppw
    for uid,req,app in ((REQ,True,False),(B,False,True)):
        one(c,"INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES (%s,1,%s,%s,%s,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')",(uid,req,app,app))
    return records,passwords

def approval(c,roles):
    requests=[]
    for role in ROLES:
        rid=c.execute('SELECT id FROM cti.roles WHERE name=%s',(role,)).fetchone()[0]
        qid=actor(c,roles,REQ,"SELECT cti.v2_request_privileged_role(1,%s,%s,clock_timestamp()+interval '30 minutes','Disposable T158 proof',gen_random_uuid())",(A,rid))[0][0]
        actor(c,roles,B,"SELECT cti.v2_decide_privileged_role(%s,'approve','Disposable T158 proof',gen_random_uuid())",(qid,))
        require(c.execute('SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(qid,)).fetchone()==('approved',),'Approval failed')
        requests.append(qid)
    return requests

def proof(pw,cluster,name,roles):
    from fastapi.testclient import TestClient
    from api.db import dpapi
    with connect(pw,name) as c: records,passwords=seed(c,cluster,name,roles)
    runtime=Runtime(name,records,dpapi); app=runtime.app()
    require(len(app.openapi()['paths'])==18,'Unexpected route count')
    print('T158B PASS - three SCRAM identities, DPAPI memory envelopes, 18 routes',flush=True)
    with TestClient(app,raise_server_exceptions=False) as client:
        for p in GETS: response(client,'GET',p,401)
        response(client,'POST','/auth/login',401,body={'email':records[1].email,'password':secrets.token_urlsafe(40)})
        tokens={r.user_id:response(client,'POST','/auth/login',200,body={'email':r.email,'password':passwords[r.user_id]})['access_token'] for r in records}
        for r in records:
            t=tokens[r.user_id]; m=response(client,'GET','/auth/me',200,t); a=response(client,'GET','/auth/access',200,t)
            require((m['user_id'],m['organization_id'],m['email'])==(r.user_id,r.organization_id,r.email) and (a['user_id'],a['organization_id'],a['email'])==(r.user_id,r.organization_id,r.email),'Profile mismatch')
            expected=1 if r.user_id==A else 0
            require(response(client,'GET','/dev/actor-check',200,t)['visible_versions']==expected,'Inactive MITRE visibility mismatch')
            listing=response(client,'GET','/stix/versions',200,t); search=response(client,'GET','/stix/search',200,t)
            require(listing['count']==search['count']==expected,'List/search isolation mismatch')
            for p in SUMMARY: response(client,'GET',p,403,t)
            response(client,'GET','/monitoring/health',200,t)
            if r.user_id==A:
                vid=listing['items'][0]['version_id']; require(vid==26705,'Unexpected baseline sample')
                response(client,'GET',f'/stix/versions/{vid}',200,t); response(client,'GET',f'/stix/graph/{vid}',200,t)
            else:
                response(client,'GET','/stix/versions/26705',404,t); response(client,'GET','/stix/graph/26705',404,t)
            require(response(client,'GET','/stix/mitre',200,t)['matrices']==[],'Inactive matrix leaked')
            response(client,'GET','/stix/dashboard',200,t)
            sources=response(client,'GET','/data/sources',200,t)
            require(sources['totals']['sources']>0 if r.user_id==A else sources['totals']['sources']==0,'Source scope mismatch')
            require(response(client,'GET','/data/taxii/catalog',200,t)['totals']=={'collections':0,'memberships':0},'Unexpected collection inventory')
            for vid in (4,5,6): response(client,'GET',f'/stix/versions/{vid}',404,t)
        print('T158C PASS - login, all protected routes, inactive MITRE and cross-org denial',flush=True)
        with connect(pw,name) as c: guard(c,cluster,name); requests=approval(c,roles)
        t=tokens[A]; perms=response(client,'GET','/auth/access',200,t)['effective_permissions']
        require({'audit.read','pipeline.metadata.read','source.document.read','stix.object.share','tenant.role.assign.basic'}<=set(perms),'Approved HTTP permissions missing')
        for p in SUMMARY:
            result=response(client,'GET',p,200,t)
            if p!='/data/pipeline': require(result['organization_id']==1,'Wrong summary scope')
            response(client,'GET',p,403,tokens[B])
        print('T158D PASS - governed approvals on existing token; scoped summary contracts',flush=True)
        with connect(pw,name) as c:
            guard(c,cluster,name)
            for qid in requests: actor(c,roles,B,"SELECT cti.v2_decide_privileged_role(%s,'revoke','Disposable T158 proof',gen_random_uuid())",(qid,))
        for p in SUMMARY: response(client,'GET',p,403,t)
        response(client,'GET','/auth/me',200,t); response(client,'GET','/monitoring/health',200,t)
        for token in tokens.values():
            response(client,'POST','/auth/logout',200,token)
            for p in GETS: response(client,'GET',p,401,token)
        print('T158E PASS - same-token revocation, identity preserved, logout and all-route denial',flush=True)

def verify_rehearsal_snapshot(state, source, record):
    # T157 recorded capture(), not the pre-migration 56-table collect().
    require(record.get('candidate_sha256')==SQL_HASHES,'Wrong T157 candidate hashes')
    old=set(source[0]['data']); new=set(state[0]['data'])
    require(len(old)==56 and not (old & TABLES) and new==old|TABLES and len(new)==59,'Unexpected T157 table inventory')
    require(state[0]['data']['users'][0]==state[0]['data']['v2_db_actor_bindings'][0]==0,'Unexpected retained user/binding')
    marker_check(record,source,state)


def collect_rehearsal(password,cluster):
    # Same projection and session settings as the successful T157 postcommit check.
    with connect(password,DB) as c:
        c.execute('SET TRANSACTION READ ONLY')
        g=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_read_only'),current_setting('transaction_isolation'),current_setting('server_version_num')::int").fetchone()
        require(g is not None and g[:4]==(DB,str(REHEARSAL_PORT),'postgres','postgres') and g[4] in (HOST,HOST+'/32') and Path(g[5]).resolve()==cluster.resolve() and g[6:8]==('on','read committed') and 180000<=g[8]<190000,'Wrong T157 read-only recheck target')
        check_bootstrap(c)
        require(not c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend')").fetchone()[0],'Close other rehearsal clients')
        setup(c)
        check_inactive(c)
        return capture(c)


def main():
    from psycopg import sql
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'mitre_install_rehearsal.json'; done=root/'http_actor_proof.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted T157 rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior proof or running cluster; inspect')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type PROVE-HTTP-14: ').strip()=='PROVE-HTTP-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    name=PREFIX+secrets.token_hex(8); require(valid_target(name),'Wrong clone name'); roles={u:'cti_api_r14_'+name[-16:]+'_'+s for u,s in ((REQ,'r'),(A,'a'),(B,'b'))}
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'http_proof_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect_rehearsal(pw,cluster); verify_rehearsal_snapshot(before,source,record)
        print('T158A0 PASS - T157 59-table snapshot and inactive MITRE policy revalidated',flush=True)
        with connect(pw,'postgres',True) as admin:
            guard(admin,cluster,'postgres')
            require(not admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=%s AND backend_type='client backend')",(DB,)).fetchone()[0],'Rehearsal clients present')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_database WHERE left(datname,%s)=%s)',(len(PREFIX),PREFIX)).fetchone()[0],'Previous clone present')
            require(not admin.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE left(rolname,12)='cti_api_r14_')").fetchone()[0],'Previous proof roles present')
            print('Creating disposable rehearsal clone:',name,flush=True)
            admin.execute(sql.SQL('CREATE DATABASE {} TEMPLATE {} ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(DB)))
            oid=admin.execute('SELECT oid FROM pg_database WHERE datname=%s',(name,)).fetchone()[0]
            admin.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal('CTI14 HTTP proof '+name)))
            try:
                admin.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
                admin.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
                print('T158A PASS - accepted T157 baseline and isolated clone',flush=True)
                proof(pw,cluster,name,roles)
            finally:
                guard(admin,cluster,'postgres')
                require(admin.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,'CTI14 HTTP proof '+name),'Clone identity mismatch; inspect')
                admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                for role in roles.values():
                    row=admin.execute("SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname=%s",(role,)).fetchone()
                    if row is not None:
                        require(row==('CTI14 HTTP proof '+name,),'Role marker mismatch; inspect')
                        admin.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))
                print('T158F PASS - proof clone and temporary login roles removed',flush=True)
        after=collect_rehearsal(pw,cluster)
        verify_rehearsal_snapshot(after,source,record)
        require(before==after,'Retained rehearsal changed')
        print('T158F2 PASS - retained 59-table snapshot, catalog and extra ACL unchanged',flush=True)
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during proof')
        print('T158G PASS - checked main unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':before[0],'scope':'ASGI HTTP/SCRAM/DPAPI in memory; no real account enrollment'},f,indent=2)
    print('STAGE 14 APP HTTP ACTORS VERIFIED - CLONE AND ROLES REMOVED; MAIN UNCHANGED',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly; send redacted output. Never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None
