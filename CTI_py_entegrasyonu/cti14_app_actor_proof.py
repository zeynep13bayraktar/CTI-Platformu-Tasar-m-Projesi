"""Stage 14: authorized SQL actor proof, only in disposable clone of 55433 rehearsal."""
from __future__ import annotations
import getpass, json, os, re, secrets, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run, check_bootstrap
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID
from cti14_app_foundation import same_json

PREFIX='cti14act_'
ORG2=900000001401
REQ,A,B=900000001402,900000001403,900000001404
PRIV=('CTI v2 Org Administrator','CTI v2 Marking Manager','CTI v2 IAM Manager','CTI v2 Membership Manager','CTI v2 Group Manager','CTI v2 Role Catalog Manager','CTI v2 Audit Reader')
FUNCS=('sharing_governance_summary_app','iam_summary_app','audit_summary_app')
STATUSES=('success','failure','denied','unknown')
ACTIONS=set('iam.privileged.request iam.privileged.approve iam.privileged.revoke iam.role.grant iam.role.revoke iam.membership.add iam.membership.remove stix.object.share stix.object.share.revoke taxii.export.approve taxii.export.revoke marking.clearance.grant marking.clearance.revoke'.split())

def clone_name(name): return bool(re.fullmatch(PREFIX+r'[0-9a-f]{16}',name))

def marker_check(record,source,rehearsal):
    require(record['run_id']==RUN_ID and same_json(record['source_snapshot'],source[0]) and same_json(record['rehearsal_snapshot'],rehearsal[0]),'State changed since foundation acceptance')

def guard(c,cluster,db):
    g=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_read_only'),current_setting('transaction_isolation'),current_setting('server_version_num')::int").fetchone()
    require(g[:4]==(db,str(REHEARSAL_PORT),'postgres','postgres') and g[4] in (HOST,HOST+'/32') and Path(g[5]).resolve()==cluster.resolve() and g[6:8]==('off','read committed') and 180000<=g[8]<190000,'Wrong rehearsal target')
    check_bootstrap(c)

def connect(password,db,auto=False):
    import psycopg
    return psycopg.connect(host=HOST,hostaddr=HOST,port=REHEARSAL_PORT,dbname=db,user='postgres',password=password,connect_timeout=10,autocommit=auto,options=r'-c default_transaction_read_only=off -c default_transaction_isolation=read\ committed -c statement_timeout=180000 -c lock_timeout=5000')

def actor(c,roles,uid,query,params=()):
    from psycopg import sql
    c.execute(sql.SQL('SET LOCAL SESSION AUTHORIZATION {}').format(sql.Identifier(roles[uid])))
    require(c.execute('SELECT cti.v2_actor_id()').fetchone()==(uid,),'Actor binding mismatch')
    result=c.execute(query,params).fetchall()
    c.execute('RESET SESSION AUTHORIZATION')
    return result

def one(c,query,params=()):
    require(c.execute(query,params).rowcount==1,'Fixture row count mismatch')

def profile(c,roles,uid,org):
    email=f'actor{uid}@example.invalid'
    require(actor(c,roles,uid,'SELECT * FROM cti.v2_auth_self_profile_app()')==[(uid,org,email)],'Wrong profile')
    rows=actor(c,roles,uid,'SELECT * FROM cti.v2_auth_self_access_app()')
    require(len(rows)==1 and rows[0][:3]==(uid,org,email),'Wrong access profile')
    expected=c.execute('SELECT code FROM cti.permissions WHERE cti.v2_has_permission(%s,%s,code) ORDER BY code',(uid,org)).fetchall()
    require(rows[0][5]==[x[0] for x in expected],'Access permissions mismatch')
    return set(rows[0][5])

def summary(c,roles,uid,fn):
    require(fn in FUNCS,'Unknown summary')
    return actor(c,roles,uid,'SELECT cti.'+fn+'()')[0][0]

def expected_audit(c,org):
    counts=dict.fromkeys(STATUSES,0)
    for status,n in c.execute('SELECT event_status,count(*) FROM cti.audit_logs WHERE organization_id=%s GROUP BY event_status',(org,)): counts[status]=n
    counts['total']=sum(counts.values())
    rows=[]
    for t,kind,status,action in c.execute("SELECT to_char(occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),actor_kind,event_status,action FROM cti.audit_logs WHERE organization_id=%s ORDER BY occurred_at DESC,id DESC LIMIT 100",(org,)):
        rows.append(dict(occurred_at=t,actor_kind=kind,event_status=status,action=action if action in ACTIONS else 'other'))
    return dict(organization_id=org,counts=counts,recent=rows)

def assert_scope(payload,org,keys):
    require(isinstance(payload,dict) and set(payload)==set(keys) and payload['organization_id']==org,'Unexpected summary projection or organization')

def proof(c,cluster,name):
    from psycopg import sql, Error
    guard(c,cluster,name)
    require(clone_name(name),'Wrong disposable DB name')
    require(c.execute('SELECT count(*) FROM cti.users').fetchone()==(0,) and c.execute('SELECT count(*) FROM cti.organizations').fetchone()==(1,),'Fixture baseline mismatch')
    org1=c.execute('SELECT id FROM cti.organizations WHERE is_active AND v2_platform_owner').fetchone()[0]
    require(org1!=ORG2,'Organization collision')
    roles={uid:name+'_'+suffix for uid,suffix in ((REQ,'r'),(A,'a'),(B,'b'))}
    # Roles live only in this transaction; no passwords and no connection grant.
    for role in roles.values():
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD NULL INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
    one(c,"INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES (%s,'CTI14 proof only',true,false)",(ORG2,))
    primary={REQ:org1,A:org1,B:ORG2}
    for uid,org in primary.items():
        one(c,'INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES (%s,%s,%s,%s,true)',(uid,org,f'actor{uid}@example.invalid',f'cti14-proof-{uid}'))
        one(c,'INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) SELECT rolname,%s,true,oid FROM pg_roles WHERE rolname=%s',(uid,roles[uid]))
        for memberorg in (org1,ORG2):
            one(c,'INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,%s,true)',(uid,memberorg))
        one(c,"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Viewer'",(uid,org))
    for uid,org in primary.items():
        require(profile(c,roles,uid,org)=={'stix.object.read'},'Unexpected baseline permission')
        require(all(summary(c,roles,uid,f) is None for f in FUNCS),'Unexpected baseline summary')
    print('T153B PASS - three bound actors, exact profiles and baseline denials',flush=True)
    # Distinct counts exercise tenant isolation, rather than identical empty group summaries.
    require(c.execute('SELECT count(*) FROM cti.v2_groups').fetchone()==(0,),'Unexpected groups baseline')
    for gid,org,enabled in ((900000001405,org1,True),(900000001406,ORG2,True),(900000001407,ORG2,False)):
        one(c,"INSERT INTO cti.v2_groups(id,organization_id,name,enabled) OVERRIDING SYSTEM VALUE VALUES (%s,%s,%s,%s)",(gid,org,'CTI14 group '+str(gid),enabled))
    # Synthetic authority fixtures only, no direct privileged assignment.
    for org,approver in ((org1,B),(ORG2,A)):
        for uid,req,app in ((REQ,True,False),(approver,False,True)):
            one(c,"INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES (%s,%s,%s,%s,%s,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')",(uid,org,req,app,app))
    for org,status,action in ((org1,'success','iam.role.grant'),(ORG2,'denied','iam.role.revoke'),(None,'failure','CTI14_PRIVATE_ACTION'),(org1,'unknown','CTI14_PRIVATE_ACTION')):
        one(c,"INSERT INTO cti.audit_logs(organization_id,actor_kind,event_status,action,metadata) VALUES (%s,'system',%s,%s,jsonb_build_object('secret','CTI14_PRIVATE_METADATA'))",(org,status,action))
    try:
        with c.transaction():
            one(c,"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Audit Reader'",(A,org1))
    except Error as e:
        require(e.sqlstate=='42501' and e.diag.message_primary=='Privileged assignment requires approved request','Unexpected direct-assignment denial')
    else: raise RuntimeError('Unapproved privileged assignment succeeded')
    requests=[]
    for org,target,approver in ((org1,A,B),(ORG2,B,A)):
        for role in PRIV:
            print('STEP - governance approval',org,role,flush=True)
            rid=c.execute('SELECT id FROM cti.roles WHERE name=%s AND v2_custom_org IS NULL AND NOT v2_custom_retired',(role,)).fetchone()[0]
            qid=actor(c,roles,REQ,"SELECT cti.v2_request_privileged_role(%s,%s,%s,clock_timestamp()+interval '30 minutes','Disposable CTI14 proof',gen_random_uuid())",(org,target,rid))[0][0]
            actor(c,roles,approver,"SELECT cti.v2_decide_privileged_role(%s,'approve','Disposable CTI14 proof',gen_random_uuid())",(qid,))
            require(c.execute('SELECT status,organization_id,requested_by,target_user,approved_by FROM cti.v2_privileged_requests WHERE id=%s',(qid,)).fetchone()==('approved',org,REQ,target,approver),'Approval mismatch')
            requests.append((qid,approver))
    for uid,org in ((A,org1),(B,ORG2)):
        perms=profile(c,roles,uid,org)
        require({'audit.read','stix.object.share','taxii.export.approve','tenant.membership.manage.basic','tenant.group.manage.basic','tenant.role.catalog.manage','tenant.role.assign.basic','marking.clearance.manage','stix.object.members.manage'}<=perms,'Missing approved permission')
        p=summary(c,roles,uid,'sharing_governance_summary_app'); assert_scope(p,org,('organization_id','sharing','approvals'))
        n,embargoed=c.execute('SELECT count(*),count(*) FILTER(WHERE embargo_until>statement_timestamp()) FROM cti.object_access_policies WHERE owner_organization_id=%s',(org,)).fetchone()
        require(p['sharing']==dict(policies=n,private=n,organization=0,shared=0,public=0,redistribution_allowed=0,embargoed=embargoed,object_grants=0,read_grants_in_window=0,redistribution_grants_in_window=0,collection_permissions=0),'Sharing scope/count mismatch')
        require(p['approvals']==dict(decisions=0,pending=0,approved=0,denied=0,revoked=0,approved_in_window=0),'Approval summary mismatch')
        p=summary(c,roles,uid,'iam_summary_app'); assert_scope(p,org,('organization_id','membership','groups','catalog','assignments','clearances','restrictions'))
        users=sum(x==org for x in primary.values())
        require(p['membership']==dict(primary_accounts=users,active_primary_accounts=users,memberships=3,effective_memberships=3),'Membership scope/count mismatch')
        require(p['groups']==dict(groups=1 if org==org1 else 2,enabled_groups=1,group_memberships=0,group_roles=0),'Group counts mismatch')
        require(p['catalog']==dict(built_in_roles=9,active_custom_roles=0,retired_custom_roles=0,permission_links=17),'Role catalog mismatch')
        require(p['assignments']==dict(direct_assignments=users+len(PRIV),privileged_assignment_rows=len(PRIV)),'Assignment count mismatch')
        restrictions=c.execute('SELECT count(*) FROM cti.v2_object_restrictions r JOIN cti.object_access_policies p ON p.version_id=r.version_id WHERE p.owner_organization_id=%s AND r.enabled',(org,)).fetchone()[0]
        members=c.execute('SELECT count(*) FROM cti.v2_authorized_members m JOIN cti.object_access_policies p ON p.version_id=m.version_id WHERE p.owner_organization_id=%s',(org,)).fetchone()[0]
        require(p['clearances']==dict(clearance_rows=0,in_time_window=0) and p['restrictions']==dict(policies=n,enabled_restrictions=restrictions,authorized_member_rows=members),'Marking/member summary mismatch')
        expected=expected_audit(c,org)
        require(expected['counts']['total']>0 and summary(c,roles,uid,'audit_summary_app')==expected,'Audit scope or redaction mismatch')
        require(actor(c,roles,uid,"SELECT NOT(has_table_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,'cti.audit_logs','SELECT,INSERT,UPDATE'))")==[(True,)],'Direct audit ACL exposed')
    require(all(summary(c,roles,REQ,f) is None for f in FUNCS),'Requester unexpectedly authorized')
    print('T153C PASS - fourteen governed approvals, two-organization exact summary checks and audit redaction',flush=True)
    for qid,approver in requests:
        actor(c,roles,approver,"SELECT cti.v2_decide_privileged_role(%s,'revoke','Disposable CTI14 proof finished',gen_random_uuid())",(qid,))
        require(c.execute('SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(qid,)).fetchone()==('revoked',),'Revoke failed')
    for uid,org in primary.items():
        require(profile(c,roles,uid,org)=={'stix.object.read'},'Revocation permission mismatch')
        require(all(summary(c,roles,uid,f) is None for f in FUNCS),'Summary survived revocation')
    print('T153D PASS - all approvals revoked; normal identity retained; summary access denied',flush=True)


def main():
    from psycopg import sql
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'app_foundation_rehearsal.json'; done=root/'app_actor_proof.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior acceptance or running cluster; inspect')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type PROVE-APP-14: ').strip()=='PROVE-APP-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    name=PREFIX+secrets.token_hex(8); require(clone_name(name),'Invalid clone name'); oid=None
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'app_actor_proof_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect(REHEARSAL_PORT,pw,cluster); marker_check(record,source,before)
        with connect(pw,'postgres',True) as admin:
            guard(admin,cluster,'postgres')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=%s AND backend_type=\'client backend\')',(DB,)).fetchone()[0],'Rehearsal clients present')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_database WHERE left(datname,%s)=%s)',(len(PREFIX),PREFIX)).fetchone()[0],'Previous proof clone present; inspect')
            print('Creating disposable rehearsal clone:',name,flush=True)
            admin.execute(sql.SQL('CREATE DATABASE {} TEMPLATE {} ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(DB)))
            oid=admin.execute('SELECT oid FROM pg_database WHERE datname=%s',(name,)).fetchone()[0]
            try:
                admin.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal('CTI14 actor proof '+name)))
                admin.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
                admin.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
                print('T153A PASS - accepted foundation revalidated; isolated clone created',flush=True)
                with connect(pw,name) as c:
                    try: proof(c,cluster,name)
                    finally: c.rollback()  # all temporary roles and fixture DML rolled back, clone sequences discarded below
            finally:
                guard(admin,cluster,'postgres')
                require(admin.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,'CTI14 actor proof '+name),'Clone identity mismatch; manual inspection required')
                admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                print('T153E PASS - proof clone removed; temporary roles rolled back',flush=True)
        require(before==collect(REHEARSAL_PORT,pw,cluster),'Retained rehearsal changed')
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during proof')
        print('T153F PASS - checked main state unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':before[0],'scope':'SQL actor proof only; no HTTP or production identities'},f,indent=2)
    print('STAGE 14 APP AUTHORIZED SQL ACTORS VERIFIED - CLONE REMOVED; MAIN UNCHANGED',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly. Send error and clone name; never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None
