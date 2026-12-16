"""Disposable pipeline authorization and MITRE evidence rehearsal. No persistent migration."""
from __future__ import annotations
import getpass, json, os, re, secrets, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID
from cti14_app_actor_proof import marker_check, guard, connect, actor, one, profile, ORG2, REQ, A, B
PREFIX='cti14pm_'
ROOT=Path(__file__).resolve().parent
ROLE='CTI v2 Pipeline Reader'
PERMISSION='pipeline.metadata.read'
EMPTY={'candidate_status':{},'conflict_status':{},'service_events':{},'leases':{'active':0,'expired':0}}

def clone_name(name): return bool(re.fullmatch(PREFIX+r'[0-9a-f]{16}',name))

def check_evidence(counts):
    sources,docs,invalid,targets,links,verified,eligible=counts
    require(sources==4 and docs>0 and invalid==0 and targets==eligible==31795 and links==verified and links>=targets,'MITRE technical evidence mismatch; do not loosen policy')

def check_summary(value,expected):
    require(isinstance(value,dict) and value==expected,'Unexpected pipeline aggregate or scope')

def proof(c,cluster,name):
    from psycopg import sql, Error
    guard(c,cluster,name); require(clone_name(name),'Wrong disposable DB name')
    c.execute("SET LOCAL search_path=pg_catalog,cti,pg_temp")
    c.execute("SET LOCAL row_security=on")
    c.execute("SET LOCAL statement_timeout='10min'")
    require(c.execute('SELECT count(*) FROM cti.users').fetchone()==(0,),'Unexpected actor baseline')
    c.execute((ROOT/'02_mitre_evidence_clone.sql').read_text(encoding='utf-8'),prepare=False)
    counts=c.execute("""SELECT (SELECT count(*) FROM pg_temp.pilot_source), (SELECT count(*) FROM pg_temp.pilot_docs),
    (SELECT count(*) FROM pg_temp.pilot_docs WHERE NOT valid), (SELECT count(*) FROM pg_temp.pilot_target),
    (SELECT count(*) FROM pg_temp.pilot_links), (SELECT count(*) FROM pg_temp.pilot_verified_links),
    (SELECT count(*) FROM pg_temp.pilot_eligible)""").fetchone()
    print('MITRE evidence counts (sources,docs,invalid,targets,links,verified,eligible):',counts,flush=True)
    check_evidence(counts)
    require(c.execute("SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168'").fetchone()==(31795,), 'Marking index mismatch')
    require(c.execute("SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref<>'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168'").fetchone()==(0,), 'Additional marking index entry')
    print('T154B PASS - MITRE technical source and marking evidence; no read exception installed',flush=True)
    c.execute((ROOT/'01_pipeline_candidate_clone.sql').read_text(encoding='utf-8'),prepare=False)
    require(c.execute('SELECT count(*) FROM cti.permissions').fetchone()==(20,) and c.execute('SELECT count(*) FROM cti.roles').fetchone()==(10,) and c.execute('SELECT count(*) FROM cti.role_permissions').fetchone()==(18,), 'Unexpected catalog counts')
    require(c.execute("SELECT cti.v2_privileged_codes(id) FROM cti.roles WHERE name=%s",(ROLE,)).fetchone()==([PERMISSION],),'Wrong governed role permission')
    require(c.execute('SELECT cti.pipeline_summary_app()').fetchone()==(None,),'Unbound actor received pipeline summary')
    require(c.execute("SELECT NOT(rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname='cti_pipeline_read_owner_app'").fetchone()==(True,),'Unsafe function owner')
    require(c.execute("SELECT count(*) FROM pg_auth_members WHERE roleid='cti_pipeline_read_owner_app'::regrole OR member='cti_pipeline_read_owner_app'::regrole").fetchone()==(0,),'Unsafe owner membership')
    require(c.execute("SELECT count(*) FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='cti.pipeline_summary_app()'::regprocedure AND (a.grantee NOT IN ('cti_pipeline_read_owner_app'::regrole,'cti_tenant_reader'::regrole) OR a.privilege_type<>'EXECUTE' OR a.is_grantable AND a.grantee<>'cti_pipeline_read_owner_app'::regrole)").fetchone()==(0,),'Unexpected function ACL')
    org=c.execute('SELECT id FROM cti.organizations WHERE is_active AND v2_platform_owner').fetchone()[0]
    require(org==1,'Unexpected source owner')
    roles={uid:name+'_'+suffix for uid,suffix in ((REQ,'r'),(A,'a'),(B,'b'))}
    for role in roles.values():
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD NULL INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
    one(c,"INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES (%s,'CTI14 pipeline proof only',true,false)",(ORG2,))
    for uid,primary in ((REQ,org),(A,org),(B,ORG2)):
        one(c,'INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES (%s,%s,%s,%s,true)',(uid,primary,f'actor{uid}@example.invalid',f'cti14-pipeline-{uid}'))
        one(c,'INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) SELECT rolname,%s,true,oid FROM pg_roles WHERE rolname=%s',(uid,roles[uid]))
        for memberorg in (org,ORG2):
            one(c,'INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,%s,true)',(uid,memberorg))
        role='CTI v2 Analyst' if uid==A else 'CTI v2 Viewer'
        one(c,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(uid,primary,role))
    def summary(uid): return actor(c,roles,uid,'SELECT cti.pipeline_summary_app()')[0][0]
    for uid,primary in ((REQ,org),(A,org),(B,ORG2)):
        require(PERMISSION not in profile(c,roles,uid,primary) and summary(uid) is None,'Baseline denial failed')
        require(actor(c,roles,uid,"SELECT NOT EXISTS(SELECT 1 FROM unnest(ARRAY['cti.stix_ingestion_items','cti.stix_version_conflicts','cti.v2_ingest_service_events','cti.v2_ingest_work_leases']) t(n) WHERE has_table_privilege(session_user,t.n,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,t.n,'SELECT,INSERT,UPDATE'))")==[(True,)],'Direct pipeline ACL exposed')
    try:
        with c.transaction():
            one(c,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(A,org,ROLE))
    except Error as e:
        require(e.sqlstate=='42501' and e.diag.message_primary=='Privileged assignment requires approved request','Wrong direct-assignment denial')
    else: raise RuntimeError('Unapproved assignment succeeded')
    for o,approver in ((org,B),(ORG2,A)):
        for uid,req,app in ((REQ,True,False),(approver,False,True)):
            one(c,"INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES (%s,%s,%s,%s,%s,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')",(uid,o,req,app,app))
    requests=[]
    rid=c.execute('SELECT id FROM cti.roles WHERE name=%s',(ROLE,)).fetchone()[0]
    for o,target,approver in ((org,A,B),(ORG2,B,A)):
        qid=actor(c,roles,REQ,"SELECT cti.v2_request_privileged_role(%s,%s,%s,clock_timestamp()+interval '30 minutes','Disposable pipeline proof',gen_random_uuid())",(o,target,rid))[0][0]
        actor(c,roles,approver,"SELECT cti.v2_decide_privileged_role(%s,'approve','Disposable pipeline proof',gen_random_uuid())",(qid,))
        require(c.execute('SELECT status,organization_id,requested_by,target_user,approved_by FROM cti.v2_privileged_requests WHERE id=%s',(qid,)).fetchone()==('approved',o,REQ,target,approver),'Approval mismatch')
        requests.append((qid,approver))
    require(PERMISSION in profile(c,roles,A,org) and PERMISSION in profile(c,roles,B,ORG2),'Approved permission missing')
    require(summary(B) is None and summary(REQ) is None,'Second permission gate failed')
    require(c.execute('SELECT count(*) FROM cti.data_sources WHERE owner_organization_id IS DISTINCT FROM %s',(org,)).fetchone()==(0,),'Unexpected source ownership')
    require(c.execute('SELECT count(*) FROM cti.stix_version_conflicts').fetchone()==(0,) and c.execute('SELECT count(*) FROM cti.v2_ingest_work_leases').fetchone()==(0,),'Unexpected pipeline baseline')
    expected={'candidate_status':dict(c.execute('SELECT status,count(*) FROM cti.stix_ingestion_items GROUP BY status').fetchall()),'conflict_status':{},'service_events':dict(c.execute("SELECT stage||':'||event,count(*) FROM cti.v2_ingest_service_events GROUP BY stage,event").fetchall()),'leases':{'active':0,'expired':0}}
    require(expected['candidate_status']=={'imported':31796,'duplicate':304} and sum(expected['service_events'].values())==401,'Pipeline baseline counts changed')
    check_summary(summary(A),expected)
    one(c,"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Analyst'",(B,ORG2))
    require({'source.document.read',PERMISSION}<=profile(c,roles,B,ORG2),'Foreign source permission missing')
    check_summary(summary(B),EMPTY)
    print('T154C PASS - two governed approvals, dual permission gate, actual owner aggregate, foreign empty, direct ACL denied',flush=True)
    # Revoke through original governance RPC; no new grant tables or trigger exceptions.
    for qid,approver in requests:
        actor(c,roles,approver,"SELECT cti.v2_decide_privileged_role(%s,'revoke','Disposable pipeline proof finished',gen_random_uuid())",(qid,))
        require(c.execute('SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(qid,)).fetchone()==('revoked',),'Revocation failed')
    require(all(summary(uid) is None for uid in roles),'Revoked pipeline access remains')
    print('T154D PASS - both approvals revoked; same SQL actors denied',flush=True)

def main():
    from psycopg import sql
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'app_actor_proof.json'; done=root/'pipeline_mitre_candidate_proof.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior acceptance or running cluster; inspect')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type PROVE-PIPE-MITRE-14: ').strip()=='PROVE-PIPE-MITRE-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    name=PREFIX+secrets.token_hex(8); require(clone_name(name),'Invalid clone name'); oid=None
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'pipeline_mitre_candidate_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect(REHEARSAL_PORT,pw,cluster); marker_check(record,source,before)
        with connect(pw,'postgres',True) as admin:
            guard(admin,cluster,'postgres')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=%s AND backend_type=\'client backend\')',(DB,)).fetchone()[0],'Rehearsal clients present')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_database WHERE left(datname,%s)=%s)',(len(PREFIX),PREFIX)).fetchone()[0],'Previous proof clone present; inspect')
            print('Creating disposable rehearsal clone:',name,flush=True)
            admin.execute(sql.SQL('CREATE DATABASE {} TEMPLATE {} ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(DB)))
            oid=admin.execute('SELECT oid FROM pg_database WHERE datname=%s',(name,)).fetchone()[0]
            try:
                admin.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal('CTI14 pipeline MITRE proof '+name)))
                admin.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
                admin.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
                print('T154A PASS - accepted SQL actor baseline revalidated; disposable clone created',flush=True)
                with connect(pw,name) as c:
                    try: proof(c,cluster,name)
                    finally: c.rollback()  # all temporary roles and fixture DML rolled back, clone sequences discarded below
            finally:
                guard(admin,cluster,'postgres')
                require(admin.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,'CTI14 pipeline MITRE proof '+name),'Clone identity mismatch; manual inspection required')
                admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                print('T154E PASS - disposable clone removed; temporary roles rolled back',flush=True)
        require(before==collect(REHEARSAL_PORT,pw,cluster),'Retained rehearsal changed')
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during proof')
        print('T154F PASS - checked main state unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':before[0],'scope':'pipeline candidate and MITRE technical evidence only; no persistent migration or approval'},f,indent=2)
    print('STAGE 14 PIPELINE CANDIDATE AND MITRE EVIDENCE VERIFIED - CLONE REMOVED; NO APPROVAL OR MIGRATION',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly. Send error and clone name; never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None
