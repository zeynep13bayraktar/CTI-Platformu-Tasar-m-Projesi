"""T163 first actual local Analyst. Writes main, never changes HBA or activates MITRE."""
import getpass, json, os, secrets, warnings
from pathlib import Path
import cti14_main_cutover as cut
import cti14_mitre_install as mitre
import cti14_hba_scope as hba
from cti14_runtime_prepare import check_state
from cti14_restore_rehearsal import require,digest
from cti14_pipeline_install import ROLE_QUERY,MEMBER_QUERY
from cti_main_runtime_candidate import MainRuntimeCandidate,DB,HOST,PORT
from cti_main_vault import write_vault,load_vault,sha
from api.auth_users_dev import Credential,normalize_email
from api.auth_verify_dev import derive
from cti_app_rehearsal.runtime import principal_of

ROLE='CTI v2 Analyst'
CHANGED={'users','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles'}
SCOPE='T163 first real local Analyst; SCRAM/HBA and persistent DPAPI verified; ASGI smoke only'

def validate_password(p,again,admin):
    require(12<=len(p)<=128 and p==again and p!=admin and not p.isspace(),'Application password length, confirmation or reuse invalid')
    p.encode('utf-8')

def validate_delta(before,after,role,old_roles,new_roles,old_members,new_members,uid):
    a,_,ea=before; b,_,eb=after
    require(a['catalog']==b['catalog'] and ea==eb,'CTI catalog or ACL changed')
    require(a['data'].keys()==b['data'].keys() and CHANGED<=a['data'].keys(),'Table inventory changed')
    require(all(a['data'][k]==b['data'][k] for k in a['data'].keys()-CHANGED),'Unexpected table data change')
    require(all(a['data'][k][0]==0 and b['data'][k][0]==1 for k in CHANGED),'Enrollment row count mismatch')
    require(a['sequences'].keys()==b['sequences'].keys() and all(a['sequences'][k]==b['sequences'][k] for k in a['sequences'] if k!='users_id_seq') and b['sequences']['users_id_seq']==[uid,True],'Unexpected sequence delta')
    require([r for r in new_roles if r[0]!=role]==old_roles and [r for r in new_roles if r[0]==role]==[(role,False,True,False,False,True,False,-1,None,False,None)],'Unexpected role delta')
    require([r for r in new_members if r[1]!=role]==old_members and [r for r in new_members if r[1]==role]==[('cti_tenant_reader',role,'postgres',False,True,True)],'Unexpected membership delta')

def check_hba(c,out,record,plan,accepted):
    from api.db import plain_path
    prep=hba.read_json(out/'hba_scope_t162'/'prepared.json'); role=plan['planned_role']
    require(accepted['scope']==prep['scope']==hba.SCOPE and accepted['run_id']==prep['run_id']==hba.RUN_ID and accepted['main_identity']==prep['main_identity']==record['main_identity'] and accepted['role']==prep['role']==role,'HBA acceptance mismatch')
    path=plain_path(Path(c.execute('SHOW hba_file').fetchone()[0]),False)
    original=plain_path(out/'hba_scope_t162'/'pg_hba.original',False).read_bytes(); raw=path.read_bytes()
    require(str(path)==accepted['hba_file']==prep['hba_file'] and sha(original)==accepted['original_sha256']==prep['original_sha256'] and sha(raw)==accepted['live_sha256'] and hba.normalized(raw)==hba.prefix(original,role,prep['local']),'HBA file changed')
    rows=hba.read_rows(c); hba.check_prefix(rows,role,prep['local'],path,prep['old_hash']); require(hba.remaining_hash(rows)==accepted['parsed_hash'],'HBA parsed inventory changed')

def check_rows(c,r,rid):
    require(c.execute('SELECT id,organization_id,email,is_active,v2_offboarded FROM cti.users').fetchall()==[(r.user_id,1,r.email,True,False)],'User identity mismatch')
    require(c.execute('SELECT db_role::text,user_id,enabled,db_role_oid FROM cti.v2_db_actor_bindings').fetchall()==[(r.db_role,r.user_id,True,r.db_role_oid)],'Binding mismatch')
    require(c.execute('SELECT user_id,organization_id,enabled FROM cti.v2_org_memberships').fetchall()==[(r.user_id,1,True)],'Organization membership mismatch')
    require(c.execute('SELECT user_id,organization_id,role_id,v2_privileged_request_id FROM cti.v2_org_user_roles').fetchall()==[(r.user_id,1,rid,None)],'Application role mismatch')
    require(c.execute("SELECT rolpassword LIKE 'SCRAM-SHA-256$%%' FROM pg_authid WHERE rolname=%s",(r.db_role,)).fetchone()==(True,),'SCRAM verifier missing')

def db_inventory(c):
    return c.execute('SELECT datname,datallowconn,datacl::text FROM pg_database ORDER BY datname').fetchall()

def actor_proof(r,identity,loader,other_dbs,apppw):
    import psycopg
    from fastapi.testclient import TestClient
    runtime=MainRuntimeCandidate(identity['database_oid'],loader)
    with runtime.connection(principal_of(r)) as c:
        require(c.execute('SELECT count(*) FROM cti.stix_object_versions').fetchone()==(1,),'Inactive MITRE visibility mismatch')
    # Real TCP with the correct generated password. Require an explicit HBA reject,
    # not merely a network error or invalid password. No database query on other DBs.
    for db in other_dbs:
        try:
            with psycopg.connect(host=HOST,hostaddr=HOST,port=PORT,dbname=db,user=r.db_role,password=r.db_password,connect_timeout=5,require_auth='scram-sha-256'):
                raise RuntimeError('Unexpected other database connection accepted')
        except psycopg.OperationalError as e:
            require('pg_hba.conf rejects connection' in str(e),'Other DB rejection not explicitly attributable to HBA')
    print('T163D PASS - actual SCRAM actor and explicit HBA rejection for other connectable databases:',len(other_dbs),flush=True)
    app=runtime.app()
    with TestClient(app,raise_server_exceptions=False) as client:
        def req(method,path,status,token=None,body=None):
            args={'headers':{'Authorization':'Bearer '+token} if token else {}}
            if body is not None:args['json']=body
            res=client.request(method,'/api/v1'+path,**args)
            require(res.status_code==status,'HTTP '+path+' expected '+str(status)+' got '+str(res.status_code))
            return res.json()
        req('GET','/auth/me',401)
        req('POST','/auth/login',401,body={'email':r.email,'password':secrets.token_urlsafe(32)})
        token=req('POST','/auth/login',200,body={'email':r.email,'password':apppw})['access_token']
        me=req('GET','/auth/me',200,token); require((me['user_id'],me['organization_id'],me['email'])==(r.user_id,1,r.email),'HTTP profile mismatch')
        access=req('GET','/auth/access',200,token); require(set(access['effective_permissions'])=={'stix.object.read','source.document.read','taxii.collection.read'},'Unexpected HTTP permissions')
        require(req('GET','/stix/versions',200,token)['count']==1,'Unexpected visible versions')
        for p in ('/data/pipeline','/data/sharing/summary','/admin/iam/summary','/monitoring/audit'):req('GET',p,403,token)
        req('GET','/monitoring/health',200,token); req('POST','/auth/logout',200,token); req('GET','/auth/me',401,token)
    print('T163E PASS - persistent vault login, basic access, inactive MITRE, privileged denial and logout (ASGI)',flush=True)

def main():
    from psycopg import sql
    from api.db import dpapi,plain_path
    from api.provision_auth_fixtures_dev import scram_verifier
    out,record,plan=hba.context(); role=plan['planned_role']; accepted=hba.read_json(out/'hba_scope_t162'/'accepted.json')
    root=plain_path(Path(os.environ['LOCALAPPDATA']),True)/'ELS_CTI_main_app_v1'
    intent=out/'main_enroll_intent.json'; pending=out/'main_enroll_precommit.json'; done=out/'main_enroll_accepted.json'
    require(not any(p.exists() for p in (intent,pending,done,root)),'Previous enrollment attempt; inspect, do not retry')
    print('WRITES MAIN: one real Analyst in organization 1; no privileged approval or MITRE access. Keep all other clients stopped.')
    require(input('Type ENROLL-MAIN-ANALYST-14: ').strip()=='ENROLL-MAIN-ANALYST-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning); pw=getpass.getpass('MAIN postgres password: ')
    email=normalize_email(input('Your actual application login email: ')); require(not email.endswith('.invalid'),'Choose a real login email, not a fixture')
    apppw=getpass.getpass('NEW application password (12-128 chars): '); again=getpass.getpass('Repeat application password: '); validate_password(apppw,again,pw); del again
    dbpw=secrets.token_urlsafe(48); salt=secrets.token_bytes(32); identity=record['main_identity']
    with cut.connect(pw,True) as c:
        cut.guard(c,identity,True); mitre.setup(c); cut.check_dynamic(c); baseline=mitre.capture(c); check_state(baseline,record); check_hba(c,out,record,plan,accepted)
        roles=c.execute(ROLE_QUERY).fetchall(); members=c.execute(MEMBER_QUERY).fetchall(); dbs=db_inventory(c)
        require(not any(x[0]==role for x in roles),'Planned role already exists')
        require(c.execute("SELECT has_database_privilege('cti_tenant_reader',current_database(),'CONNECT')").fetchone()==(True,),'Tenant reader lacks main CONNECT; inspect')
        require(c.execute('SELECT id FROM cti.organizations WHERE is_active ORDER BY id').fetchall()==[(1,)],'Unexpected organization')
        rid=c.execute('SELECT id FROM cti.roles WHERE name=%s',(ROLE,)).fetchone()[0]
    print('T163A PASS - T160/T162 exact baseline and connection scope verified',flush=True)
    with cut.connect(pw) as c:
        cut.guard(c,identity); mitre.setup(c)
        c.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT').format(sql.SQL(', ').join(sql.Identifier('cti',n) for n in sorted(baseline[0]['data']))))
        require(mitre.capture(c)==baseline and db_inventory(c)==dbs,'Baseline changed before enrollment'); check_hba(c,out,record,plan,accepted)
        cut.write_new(intent,{'scope':'main enrollment intent; not commit proof','main_identity':identity,'role':role})
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(scram_verifier(dbpw))))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
        oid=c.execute('SELECT oid FROM pg_roles WHERE rolname=%s',(role,)).fetchone()[0]
        uid=c.execute('INSERT INTO cti.users(organization_id,email,auth_subject,is_active) VALUES (1,%s,%s,true) RETURNING id',(email,'cti-main-'+secrets.token_hex(16))).fetchone()[0]
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) VALUES (%s,%s,true,%s)',(role,uid,oid))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,1,true)',(uid,))
        c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES (%s,1,%s)',(uid,rid))
        r=Credential(uid,1,email,role,oid,salt.hex(),derive(apppw,salt),dbpw); check_rows(c,r,rid)
        cut.check_dynamic(c); after=mitre.capture(c)
        validate_delta(baseline,after,role,roles,c.execute(ROLE_QUERY).fetchall(),members,c.execute(MEMBER_QUERY).fetchall(),uid)
        require(db_inventory(c)==dbs,'Database ACL changed')
        print('T163B PASS - exact four enrollment rows, one login and one membership; other data/catalog unchanged',flush=True)
        blob_sha=write_vault(root,r,identity,dpapi)
        cut.write_new(pending,{'scope':'precommit only; not runtime acceptance','main_identity':identity,'role':role,'user_id':uid,'role_oid':oid,'vault_sha256':blob_sha,'snapshot':after[0],'extra_acl_digest':digest(after[2])})
        print('T163 COMMIT REQUEST - do not interrupt',flush=True); c.commit()
    print('T163C PASS - enrollment committed; DPAPI vault written',flush=True)
    loader=lambda:[load_vault(root,identity,blob_sha,dpapi,plain_path)]
    require(loader()==[r],'Persistent vault reload failed')
    actor_proof(r,identity,loader,[n for n,allow,_ in dbs if allow and n!=DB],apppw)
    with cut.connect(pw,True) as c:
        cut.guard(c,identity,True); mitre.setup(c); check_hba(c,out,record,plan,accepted); cut.check_dynamic(c); check_rows(c,r,rid)
        require(mitre.capture(c)==after and db_inventory(c)==dbs,'Postcommit main changed')
    cut.write_new(done,{'scope':SCOPE,'run_id':hba.RUN_ID,'main_identity':identity,'role':role,'user_id':uid,'role_oid':oid,'vault_sha256':blob_sha,'main_snapshot':after[0],'extra_acl_digest':digest(after[2])})
    print('T163F PASS - committed main, HBA and inactive MITRE rechecked; private acceptance written',flush=True)
    print('STAGE 14 FIRST MAIN ACCOUNT VERIFIED - SCRAM HBA DPAPI; TCP UI ACCEPTANCE PENDING',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry or delete vault/records. Commit may have occurred. Send only redacted status; never passwords or vault.')
        raise SystemExit(1) from None
