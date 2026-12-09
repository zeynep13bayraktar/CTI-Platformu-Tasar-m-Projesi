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
from hba_rules import build_rules, LIVE_NAMES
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
    import subprocess, sys, os, hashlib
    passwords={s:secrets.token_urlsafe(40) for s in ACCOUNTS}
    admin.execute("SET password_encryption='scram-sha-256'")
    with admin.transaction():
        for stage,(name,role,n) in ACCOUNTS.items():
            admin.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2 PASSWORD {}').format(sql.Identifier(name),sql.Literal(passwords[stage])))
            admin.execute(sql.SQL('GRANT {} TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(role),sql.Identifier(name)))
            need(S(admin,"SELECT rolpassword LIKE 'SCRAM-SHA-256$%%' FROM pg_authid WHERE rolname=%s",(name,)) is True,'SCRAM verifier '+stage)
        admin.execute("INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES(1,'els',true,true)")
        admin.execute("INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed) OVERRIDING SYSTEM VALUE VALUES(1,1,'MITRE ATT&CK TAXII','taxii','https://attack-taxii.mitre.org/api/v21/',false,false)")
    # All other databases remain unchanged; the deny rule is specific to these logins.
    need(S(admin,"SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL")==0,'HBA rules parse without error')
    dbs=[x[0] for x in admin.execute("SELECT datname FROM pg_database WHERE datallowconn AND datname<>current_database() ORDER BY 1").fetchall()]
    need('postgres' in dbs and 'cti_isolation_fixture' in dbs,'other connectable databases present')
    def refused(db,name,password,expected,*,scenario,**kwargs):
        label=scenario+' | '+name+' / '+db
        try:
            with psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user=name,password=password,connect_timeout=5,**kwargs):
                raise RuntimeError('unexpected successful authentication: '+label)
        except psycopg.OperationalError as e:
            # Do not log raw connection diagnostics or secrets. Only known categories.
            msg=str(e).lower()
            known=('pg_hba.conf rejects replication connection',
                   'pg_hba.conf rejects connection',
                   'password authentication failed',
                   'no pg_hba.conf entry',
                   'permission denied to start wal sender',
                   'must be superuser or replication role to start walsender')
            observed=next((k for k in known if k in msg),'unclassified connection error')
            print('AUTH CHECK:',label,'| expected:',expected,'| observed:',observed,flush=True)
            need(observed==expected,'authentication denied '+label)
    checks=0
    for stage,(name,role,n) in ACCOUNTS.items():
        for db in dbs:
            need(S(admin,'SELECT has_database_privilege(%s,%s,\'CONNECT\')',(name,db)) is True,'CONNECT ACL exists: HBA is independent '+name+' / '+db)
            refused(db,name,passwords[stage],'pg_hba.conf rejects connection',scenario='other database'); checks+=1
        refused(h.DB,name,secrets.token_urlsafe(40),'password authentication failed',scenario='wrong password'); checks+=1
        for other,(othername,_,_) in ACCOUNTS.items():
            if other!=stage:
                refused(h.DB,othername,passwords[stage],'password authentication failed',scenario='foreign service password'); checks+=1
        refused(h.DB,name,passwords[stage],'pg_hba.conf rejects replication connection',scenario='physical replication',replication='true'); checks+=1
        with connect(h.DB,name,passwords[stage]) as sc:
            need(S(sc,'SELECT session_user')==name,'correct password and identity '+stage)
            denied(sc,'SET ROLE postgres',(),'no postgres escalation '+stage)
            denied(sc,'SET ROLE '+role,(),'no SET ROLE even to own grant '+stage)
            for other,(_,otherrole,_) in ACCOUNTS.items():
                if other!=stage: denied(sc,'SET ROLE '+otherrole,(),'no foreign service role '+stage+' / '+other)
            denied(sc,'SELECT * FROM cti.stix_object_versions LIMIT 1',(),'no direct data read '+stage)
    with connect('postgres') as ac:
        need(S(ac,'SELECT session_user')=='postgres','unrelated administrator access preserved')
    print('HBA: cross database / wrong password / replication denials:',checks,flush=True)
    def worker(stage,limit=100,raw=None,digest=None,denial=False):
        cfg={'user':ACCOUNTS[stage][0],'password':passwords[stage],'database':h.DB,'port':h.PORT}
        if raw is not None: cfg.update(raw=raw,sha256=digest)
        env={k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
        # Pipe only the stage-specific secret, never the admin secret or other worker secrets.
        p=subprocess.run([sys.executable,str(BASE/'cti_worker.py'),stage,'--limit',str(limit)],input=json.dumps(cfg).encode('utf-8'),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=900)
        try: result=json.loads(p.stdout.decode('utf-8'))
        except Exception: raise RuntimeError('worker did not return structured result: '+stage) from None
        print('WORKER:',stage,'|',json.dumps(result),flush=True)
        if denial: need(p.returncode==1 and result.get('sqlstate')=='42501','disabled source denied in worker'); return result
        need(p.returncode==0,'worker exit success '+stage); return result
    worker('collect',raw=text,digest=sha,denial=True)
    admin.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    q=worker('collect',raw=text,digest=sha); need(q['status']=='queued' and q['count']==100,'real page queued')
    again=worker('collect',raw=text,digest=sha); need(again['status']=='already_queued' and again['document_id']==q['document_id'] and again['run_id']==q['run_id'],'restart duplicate page idempotent')
    bad=json.dumps({'objects':[{}],'more':False}); badq=worker('collect',raw=bad,digest=hashlib.sha256(bad.encode()).hexdigest()); need(badq['status']=='queued','invalid fixture queued')
    first=worker('validate',10); need(first['counts']=={'validated':10},'bounded validator process')
    rest=worker('validate',100); need(rest['counts']=={'validated':90,'rejected':1} and rest['status']=='no_claimable_work','new validator process continues remaining items')
    need(worker('validate')['processed']==0,'no remaining claimable validation work')
    first=worker('import',10); need(first['counts']=={'imported':10},'bounded importer process')
    rest=worker('import',100); need(rest['counts']=={'imported':90} and rest['status']=='no_claimable_work','new importer process continues remaining items')
    need(worker('import')['processed']==0,'no remaining claimable import work')
    need(S(admin,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed")==100,'100 private fixture versions')
    need(S(admin,'SELECT count(*) FROM cti.stix_object_versions')==100,'exactly 100 versions')
    need(admin.execute('SELECT status,processed_count FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()==('completed',100),'real page finalized')
    need(admin.execute('SELECT status,processed_count FROM cti.collection_runs WHERE id=%s',(badq['run_id'],)).fetchone()==('failed',1),'invalid page finalized failed')
    need(S(admin,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'no outstanding reservations')
    actual=admin.execute('SELECT stage,actor::text,count(*) FROM cti.v2_ingest_service_events GROUP BY 1,2 ORDER BY 1,2').fetchall()
    need(actual==[(s,ACCOUNTS[s][0],n) for s,n in [('collect',3),('import',200),('validate',202)]],'405 committed audit events attributed to workers')
    admin.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    worker('collect',raw=text,digest=sha,denial=True)
    need(S(admin,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no publication')
    return {'validated':100,'rejected':1,'imported':100,'audit':actual}

def main():
    print('CTI 32.3 FIX1 | TCP AUTHENTICATION ISOLATION | NO LIVE WRITES',flush=True)
    prior=BASE.parent/'CTI_32_2_Python_Worker_Provasi'/'reports'/'20261203_133700'/'report.json'
    need(prior.is_file() and json.loads(prior.read_text(encoding='utf-8'))['status']=='isolated_python_workers_verified','32.2 successful report')
    text,sha,_=page(); pw=getpass.getpass('PostgreSQL sifresi (postgres): '); bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    reportdir=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); reportdir.mkdir(parents=True,exist_ok=False)
    tmp=Path(tempfile.mkdtemp(prefix='cti323_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'; dump=tmp/'schema.backup'; localpw=secrets.token_urlsafe(40); started=False; cleanup=True
    report={'status':'incomplete','live_writes':False,'page_sha256':sha}
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid)
            need(S(c,'SHOW transaction_read_only')=='on','source read only'); baseline(c); r,m=roles(c,26); need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 live tables'); old=schema(c); acl=acl_extra(c); need(S(c,'SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL')==0,'live HBA parses (read only)'); report['live_hba_parse_ok']=True; report['live_hba_rule_count']=S(c,'SELECT count(*) FROM pg_hba_file_rules'); report['live_ssl']=S(c,'SHOW ssl')
            snap=S(c,'SELECT pg_export_snapshot()'); h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--schema-only','--snapshot='+snap,'-f',dump],pw,timeout=300)
        del pw
        digest=file_hash(dump); pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)]); pwfile.unlink(); hba=data/'pg_hba.conf'; hba.write_bytes(build_rules(h.DB,[x[0] for x in ACCOUNTS.values()]).encode('ascii')+hba.read_bytes()); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def connect(db,user='postgres',password=localpw):
            return psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user=user,password=password,autocommit=True,connect_timeout=8)
        with connect('postgres') as c:
            need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and S(c,'SHOW port')==str(h.PORT) and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated cluster identity'); h.prepare(c,r,m,{}); c.execute('CREATE DATABASE cti_isolation_fixture')
        need(file_hash(dump)==digest,'schema archive intact'); h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with connect(h.DB) as c:
            need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated database identity'); need(schema(c)==old,'restored schema matches'); need(acl_extra(c)==acl,'restored normalized ACLs match'); need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'schema only clone'); report['exercise']=test(c,connect,text,sha)
        report['status']='isolated_service_connection_boundary_verified'; (reportdir/'live_hba_candidate.txt').write_text(build_rules(SOURCE,LIVE_NAMES),encoding='ascii')
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: temporary cluster retained; keep private:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['cleanup']=cleanup; (reportdir/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8'); print('DURUM:',report['status'],'| REPORT:',reportdir,flush=True)
        print('LIMIT: isolated TCP HBA only; no live configuration change, login, source activation, scheduler or publication; no remote or Unix socket test, production secret store, external authenticity or hard-crash test.',flush=True)
    return 0 if cleanup and report['status']=='isolated_service_connection_boundary_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
