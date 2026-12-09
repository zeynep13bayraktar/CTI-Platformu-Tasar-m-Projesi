"""Real SCRAM login test, disposable schema-only cluster. Live database read only."""
import getpass, json, secrets, shutil, socket, tempfile, traceback
from pathlib import Path
from datetime import datetime
from collections import Counter
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
from cti_31_8_prova import h, S, SOURCE, schema, baseline, page, need, file_hash
from cti_31_9_kurulum import roles, acl_extra, identity
from validator_fixture import validate
BASE=Path(__file__).resolve().parent
ACCOUNTS={'collect':('cti_fixture_collector_login','cti_ingest_service',1),
          'validate':('cti_fixture_validator_login','cti_stix_validator_service',3),
          'import':('cti_fixture_importer_login','cti_v2_import_service',3)}
CALL='SELECT cti.v2_collect_taxii_page(%s)'
VC='SELECT cti.v2_claim_validation(%s,%s)'
VF='SELECT cti.v2_finish_validation(%s,%s,%s,%s,%s)'
IC='SELECT cti.v2_claim_import(%s,%s)'
IF='SELECT cti.v2_finish_import(%s,%s)'

def denied(c,q,args,label):
    try: c.execute(q,args)
    except psycopg.Error as e:
        need(e.sqlstate=='42501',label+' ['+str(e.sqlstate)+']'); return
    raise RuntimeError('unexpected allowed operation: '+label)

def test(admin,connect,text,sha):
    passwords={s:secrets.token_urlsafe(40) for s in ACCOUNTS}
    admin.execute("SET password_encryption='scram-sha-256'")
    with admin.transaction():
        for stage,(name,role,n) in ACCOUNTS.items():
            admin.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2 PASSWORD {}').format(sql.Identifier(name),sql.Literal(passwords[stage])))
            admin.execute(sql.SQL('GRANT {} TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(role),sql.Identifier(name)))
            need(S(admin,"SELECT rolpassword LIKE 'SCRAM-SHA-256$%%' FROM pg_authid WHERE rolname=%s",(name,)) is True,'SCRAM verifier '+stage)
            need(admin.execute("SELECT a.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE b.rolname=%s",(name,)).fetchall()==[(role,False,True,False)],'only intended membership '+stage)
        admin.execute("INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES(1,'els',true,true)")
        admin.execute("INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed) OVERRIDING SYSTEM VALUE VALUES(1,1,'MITRE ATT&CK TAXII','taxii','https://attack-taxii.mitre.org/api/v21/',false,false)")
    def login(stage):
        name,role,n=ACCOUNTS[stage]
        c=connect(h.DB,name,passwords[stage])
        try:
            need(c.execute('SELECT current_user,session_user,current_database(),current_setting(\'port\')').fetchone()==(name,name,h.DB,str(h.PORT)),'real authenticated session '+stage)
            need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(current_user,p.oid,'EXECUTE')")==n,'exact executable CTI functions '+stage)
            need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege(current_user,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(current_user,r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))")==0,'no direct CTI ACL '+stage)
            for target in ['postgres','cti_tenant_reader']+[x[1] for x in ACCOUNTS.values()]+[x[0] for x in ACCOUNTS.values() if x[0]!=name]:
                denied(c,sql.SQL('SET ROLE {}').format(sql.Identifier(target)),(),'SET ROLE denied '+stage+' -> '+target)
            denied(c,'SELECT * FROM cti.stix_object_versions',(),'direct STIX read denied '+stage)
            denied(c,'UPDATE cti.data_sources SET enabled=true',(),'source activation denied '+stage)
            if stage!='collect': denied(c,CALL,(text,),'collector RPC denied '+stage)
            if stage!='validate': denied(c,VC,(1,300),'validator RPC denied '+stage)
            if stage!='import': denied(c,IC,(1,300),'importer RPC denied '+stage)
            return c
        except BaseException: c.close(); raise
    with login('collect') as col,login('validate') as val,login('import') as imp:
        denied(col,CALL,(text,),'disabled source denied')
        admin.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
        q=S(col,CALL,(text,)); need(q['status']=='queued' and q['count']==100 and q['sha256']==sha,'actual page queued with real login')
        v=Counter(); i=Counter()
        while True:
            batch=S(val,VC,(10,300))
            if not batch: break
            for w in batch:
                ok,issues=validate(w['payload']); r=S(val,VF,(w['item_id'],w['token'],Jsonb(w['payload']),ok,Jsonb(issues))); v[r['status']]+=1
        need(v=={'validated':100},'100 real objects freshly validated')
        while True:
            batch=S(imp,IC,(10,300))
            if not batch: break
            for w in batch:
                r=S(imp,IF,(w['item_id'],w['token'])); i[r['status']]+=1
        need(i=={'imported':100},'100 objects imported with separate actual login')
        need(S(admin,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed")==100,'100 private fixture versions')
        need(admin.execute('SELECT status,processed_count FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()==('completed',100),'run finalized')
        need(S(admin,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'no outstanding reservations')
        actual=admin.execute('SELECT stage,actor::text,count(*) FROM cti.v2_ingest_service_events GROUP BY 1,2 ORDER BY 1,2').fetchall()
        need(actual==[(s,ACCOUNTS[s][0],n) for s,n in [('collect',1),('import',200),('validate',200)]],'401 audit events attributed to actual distinct logins')
        admin.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
        denied(col,CALL,(text,),'disabled after fixture')
        need(S(admin,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no publication')
    return {'validated':dict(v),'imported':dict(i),'audit':actual}

def main():
    print('CTI 32.1 | REAL SCRAM LOGIN REHEARSAL | SCHEMA ONLY / NO LIVE WRITES',flush=True)
    prior=BASE.parent.parent/'CTI_31_9_Kurulum_Yedegi_20261203_131553'/'report.json'
    need(prior.is_file() and json.loads(prior.read_text(encoding='utf-8'))['status']=='local_31_9_service_schema_verified','31.9 successful report')
    text,sha,_=page(); pw=getpass.getpass('PostgreSQL sifresi (postgres): '); bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    reportdir=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); reportdir.mkdir(parents=True,exist_ok=False)
    tmp=Path(tempfile.mkdtemp(prefix='cti321_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'; dump=tmp/'schema.backup'; localpw=secrets.token_urlsafe(40); started=False; cleanup=True
    report={'status':'incomplete','live_writes':False,'page_sha256':sha}
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid)
            need(S(c,'SHOW transaction_read_only')=='on','source read only'); baseline(c); r,m=roles(c,26); need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 live tables'); old=schema(c); acl=acl_extra(c)
            snap=S(c,'SELECT pg_export_snapshot()'); h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--schema-only','--snapshot='+snap,'-f',dump],pw,timeout=300)
        del pw
        digest=file_hash(dump); pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)]); pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def connect(db,user='postgres',password=localpw):
            return psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user=user,password=password,autocommit=True,connect_timeout=8)
        with connect('postgres') as c:
            need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and S(c,'SHOW port')==str(h.PORT) and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated cluster identity'); h.prepare(c,r,m,{})
        need(file_hash(dump)==digest,'schema archive intact'); h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with connect(h.DB) as c:
            need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated database identity'); need(schema(c)==old,'restored schema matches'); need(acl_extra(c)==acl,'restored normalized ACLs match'); need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'schema only clone'); report['exercise']=test(c,connect,text,sha)
        report['status']='isolated_real_service_login_verified'
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: temporary cluster retained; keep private:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['cleanup']=cleanup; (reportdir/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8'); print('DURUM:',report['status'],'| REPORT:',reportdir,flush=True)
        print('LIMIT: disposable accounts, schema-only fixture; no live login, network, scheduler, source activation or publication; source authenticity and cross-database login isolation not covered.',flush=True)
    return 0 if cleanup and report['status']=='isolated_real_service_login_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
