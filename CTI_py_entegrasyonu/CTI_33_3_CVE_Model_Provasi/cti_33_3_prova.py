"""Schema-only clone and CISA model exercise. Never write to live database."""
import getpass, json, secrets, shutil, socket, tempfile, traceback
from pathlib import Path
from datetime import datetime, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_33_2_plan as p
from cti_31_8_prova import h,S,SOURCE,schema,baseline,need,file_hash
from cti_31_9_kurulum import acl_extra
BASE=Path(__file__).resolve().parent
PLAN=BASE.parent/'CTI_33_2_CISA_Eslestirme'/'reports'/'20261203T121804391448Z'/'plan.json'
TABLES=('v2_cve_source_snapshots','v2_cve_source_observations')

def evidence():
    manifest,records=p.snapshot()
    plan=p.kev.parse(PLAN.read_bytes())
    need(plan['summary']['status']=='cisa_kev_mapping_preflight_verified' and plan['summary']['comparison']=={'no_existing_cve_match':1810} and plan['summary']['commit']==p.COMMIT,'33.2 successful plan')
    need(plan['snapshot_sha256']==manifest['sha256'] and len(plan['records'])==len(records) and {r['cve_id']:r['record'] for r in plan['records']}==records,'mapping matches original records')
    return manifest,records

def deny(c,q,args,code,label):
    try:
        with c.transaction(): c.execute(q,args)
    except psycopg.Error as e:
        need(e.sqlstate==code,label+' '+str(e.sqlstate)); return
    raise RuntimeError('Unexpected acceptance: '+label)

def check_access(c,names):
    for role in names:
        for t in TABLES:
            need(not S(c,"SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')",(role,'cti.'+t)), 'no direct privileges '+role+' / '+t)
    need(c.execute("SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE relnamespace='cti'::regnamespace AND relname=ANY(%s) ORDER BY 1",(list(TABLES),)).fetchall()==[(t,True,True) for t in sorted(TABLES)],'both new tables FORCE RLS')

def exercise(c,manifest,records,names):
    before=schema(c)
    with c.transaction(): c.execute((BASE/'33_3_cve_model_TEST.sql').read_text(encoding='utf-8'))
    check_access(c,names)
    need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==56,'56 fixture tables')
    # All original functions, views, triggers and role memberships unchanged.
    after=schema(c)
    for k in ('fonksiyonlar','viewlar','triggerlar','roller','rol_uyelikleri','fonksiyon_yetkileri'):
        need(after[k]==before[k],'unchanged '+k)
    raw=(p.SNAPSHOT/p.kev.FILES[0]).read_bytes(); sch=(p.SNAPSHOT/p.kev.FILES[1]).read_bytes(); lic=(p.SNAPSHOT/p.kev.FILES[2]).read_bytes()
    sha=p.kev.digest(raw)
    with c.transaction():
        c.execute("INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES(1,'els',true,true)")
        source=S(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed,license_info) VALUES(1,'CISA KEV','cisa_kev',%s,false,false,'CC0 1.0 evidence retained; no publication approval') RETURNING id",('https://github.com/cisagov/kev-data',))
        doc=S(c,"INSERT INTO cti.raw_documents(source_id,external_key,original_url,raw_text,content_hash,published_at) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id",(source,'cisa.kev.commit.'+p.COMMIT,'https://raw.githubusercontent.com/cisagov/kev-data/'+p.COMMIT+'/'+p.kev.FILES[0],raw.decode('utf-8'),sha,manifest['dateReleased']))
        c.execute('INSERT INTO cti.v2_cve_source_snapshots(document_id,provider,source_revision,catalog_version,released_at,record_count,catalog_sha256,schema_bytes,schema_sha256,license_bytes,license_sha256,evidence_manifest) VALUES(%s,\'cisa_kev\',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(doc,p.COMMIT,manifest['catalogVersion'],manifest['dateReleased'],len(records),sha,sch,p.kev.digest(sch),lic,p.kev.digest(lic),Jsonb(manifest)))
        with c.cursor() as cur:
            cur.executemany('INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',[(doc,k,p.kev.digest(p.kev.canonical(v)),Jsonb(v)) for k,v in sorted(records.items())])
        need(S(c,'SELECT encode(sha256(convert_to(raw_text,\'UTF8\')),\'hex\') FROM cti.raw_documents WHERE id=%s',(doc,))==sha,'exact raw catalog hash')
        got=c.execute('SELECT cve_id,record_sha256,payload FROM cti.v2_cve_source_observations WHERE document_id=%s',(doc,)).fetchall()
        need(len(got)==1810 and all(records[k]==v and p.kev.digest(p.kev.canonical(v))==digest for k,digest,v in got),'1810 original rows round trip')
    k=sorted(records)[0]; v=records[k]; digest=p.kev.digest(p.kev.canonical(v))
    deny(c,'INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',(doc,k,digest,Jsonb(v)),'23505','duplicate CVE in same snapshot rejected')
    deny(c,'INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',(doc,'invalid',digest,Jsonb(v)),'23514','invalid CVE rejected')
    deny(c,'INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',(-1,k,digest,Jsonb(v)),'23503','missing snapshot rejected')
    deny(c,'UPDATE cti.v2_cve_source_snapshots SET license_sha256=%s WHERE document_id=%s',('0'*64,doc),'23514','license hash mismatch rejected')
    # A second provider may describe the same CVE, without merging either row.
    # Synthetic NVD shape only, rolled back; not fetched or certified NVD data.
    with c.transaction(force_rollback=True):
        ns=S(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,enabled,redistribution_allowed) VALUES(1,'Synthetic NVD fixture','nvd',false,false) RETURNING id")
        mock={'cve':{'id':k},'fixture':True}; text=p.kev.canonical(mock).decode('utf-8'); nh=p.kev.digest(text.encode())
        nd=S(c,'INSERT INTO cti.raw_documents(source_id,raw_text,content_hash) VALUES(%s,%s,%s) RETURNING id',(ns,text,nh))
        c.execute("INSERT INTO cti.v2_cve_source_snapshots(document_id,provider,source_revision,record_count,catalog_sha256,evidence_manifest) VALUES(%s,'nvd','fixture',1,%s,%s)",(nd,nh,Jsonb({'synthetic':True})))
        c.execute('INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',(nd,k,nh,Jsonb(mock)))
        need(c.execute('SELECT s.provider FROM cti.v2_cve_source_observations o JOIN cti.v2_cve_source_snapshots s USING(document_id) WHERE o.cve_id=%s ORDER BY 1',(k,)).fetchall()==[('cisa_kev',),('nvd',)],'same CVE two providers independent')
    need(S(c,'SELECT count(*) FROM cti.v2_cve_source_observations')==1810,'fixture rollback preserved original')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'no synthetic STIX objects')
    need(S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled OR redistribution_allowed')==0,'no enabled or redistributable source')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no publication')
    return {'records':1810,'tables':56,'synthetic_nvd_rolled_back':True,'publication_allowed':False}

def main():
    print('CTI 33.3 | ISOLATED CVE MODEL | NO LIVE WRITES',flush=True)
    manifest,records=evidence(); pw=getpass.getpass('PostgreSQL sifresi (postgres, salt okunur): ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as sock: sock.bind((h.HOST,h.PORT))
    rd=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); rd.mkdir(parents=True,exist_ok=False)
    tmp=Path(tempfile.mkdtemp(prefix='cti333_')); data=tmp/'cluster'; dump=tmp/'schema.backup'; pf=tmp/'pw.txt'; lp=secrets.token_urlsafe(40); started=False; cleanup=True
    report={'status':'incomplete','live_writes':False,'migration_sha256':file_hash(BASE/'33_3_cve_model_TEST.sql')}
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            need(c.execute("SELECT current_database(),current_setting('port'),current_setting('transaction_read_only'),current_setting('server_version_num')::int/10000,current_user").fetchone()==(SOURCE,'5432','on',18,'postgres'),'live read-only identity')
            sid=S(c,'SELECT system_identifier FROM pg_control_system()'); baseline(c)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 live tables')
            roles=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall(); names=[r[0] for r in roles]
            need(len(roles)==29 and not any(any(r[2:7]) for r in roles) and {r[0] for r in roles if r[-1]}=={'cti_collector_login','cti_validator_login','cti_importer_login'},'29 expected non-elevated CTI roles')
            m=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
            need(set(m)=={('cti_ingest_service','cti_collector_login',False,True,False),('cti_stix_validator_service','cti_validator_login',False,True,False),('cti_v2_import_service','cti_importer_login',False,True,False)},'expected service memberships')
            old=schema(c); acl=acl_extra(c); snap=S(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--schema-only','--snapshot='+snap,'-f',dump],pw,timeout=300)
        del pw
        dh=file_hash(dump); pf.write_text(lp+'\n',encoding='ascii'); h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pf)]); pf.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def connect(db): return psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=lp,autocommit=True,connect_timeout=8)
        def isolated(c): need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and S(c,'SHOW port')==str(h.PORT) and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated cluster identity')
        with connect('postgres') as c: isolated(c); h.prepare(c,roles,m,{})
        need(file_hash(dump)==dh,'schema archive intact'); h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],lp,timeout=300)
        with connect(h.DB) as c:
            isolated(c); actual=schema(c)
            need({k:v for k,v in actual.items() if k!='roller'}=={k:v for k,v in old.items() if k!='roller'},'restored schema matches except deliberately NOLOGIN roles')
            need(acl_extra(c)==acl,'restored normalized ACLs match')
            need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'schema-only fixture')
            report['exercise']=exercise(c,manifest,records,names)
        report['status']='isolated_cve_source_model_verified'
    finally:
        if pf.exists(): pf.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; report['status']='incomplete_cleanup_required'; print('STOP: temporary cluster retained:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['cleanup']=cleanup; (rd/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8'); print('DURUM:',report['status'],'| REPORT:',rd,flush=True)
        print('LIMIT: schema-only isolated fixture; admin-only model; no live schema/data writes, NVD fetch, tenant access, scheduling or publication.',flush=True)
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
