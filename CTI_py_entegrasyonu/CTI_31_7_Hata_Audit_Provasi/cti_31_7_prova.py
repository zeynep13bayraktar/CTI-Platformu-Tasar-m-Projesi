"""Schema-only disposable PostgreSQL rehearsal. Never writes to live PostgreSQL."""
import getpass, hashlib, json, secrets, shutil, socket, sqlite3, tempfile, traceback
from pathlib import Path
from datetime import datetime
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h
from cti_v2_gecis_provasi import inventory, file_hash, need
BASE=Path(__file__).resolve().parent
SOURCE='cti_platformu_vt'
OWNER='cti_v2_collector_rpc_owner'
FUNC='cti.v2_collect_taxii_page(text)'
S=h.scalar
SCHEMA_KEYS=('tablolar','sutunlar','kisitlamalar','rls_politikalari','fonksiyonlar','viewlar','triggerlar','indeksler','roller','rol_uyelikleri','tablo_yetkileri','fonksiyon_yetkileri')

def schema(c):
    inv=inventory(c)
    return {k:inv[k] for k in SCHEMA_KEYS}

def roledata(c):
    r=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
    names=[x[0] for x in r]
    need(len(r)==22 and set(h.ROLES)<=set(names) and not any(any(x[2:]) for x in r),'22 expected NOLOGIN non-elevated roles')
    m=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s)',(names,names)).fetchall()
    need(not m,'no CTI memberships'); return r,m

def page():
    p=BASE.parent/'CTI_30_7_MITRE_Toplayici'/'spool'/'enterprise_initial.sqlite3'
    need(p.is_file(),'existing local TAXII spool')
    with sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True) as c:
        need(c.execute('SELECT endpoint,collection,page_limit FROM scan').fetchone()==('https://attack-taxii.mitre.org/api/v21/','x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019',100),'expected Enterprise spool identity')
        raw,sha,n=c.execute('SELECT raw,sha256,item_count FROM pages WHERE n=1').fetchone()
    need(hashlib.sha256(raw).hexdigest()==sha and n==100,'actual first TAXII page hash verified')
    text=raw.decode('utf-8'); env=json.loads(text); need(len(env['objects'])==100,'100 actual objects')
    return text,sha,env

def as_role(c,role,query,args=()):
    with c.transaction():
        c.execute(sql.SQL('SET LOCAL SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        row=c.execute(query,args).fetchone()
        c.execute('RESET SESSION AUTHORIZATION')
        return row[0] if row else None

def denied(c,role,query,args,label,code='42501'):
    try: as_role(c,role,query,args)
    except psycopg.Error as e:
        need(e.sqlstate==code,label+' ['+str(e.sqlstate)+']'); return
    raise RuntimeError('unexpected success: '+label)

def test(c,text,sha,env):
    # Only synthetic source activation in isolated schema, never copied live rows.
    c.execute("INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES(1,'els',true,true)")
    c.execute("INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed) OVERRIDING SYSTEM VALUE VALUES(1,1,'MITRE ATT&CK TAXII','taxii','https://attack-taxii.mitre.org/api/v21/',false,false)")
    c.execute("INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES(2,'fixture customer',true,false)")
    c.execute("INSERT INTO cti.data_sources(id,owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed) OVERRIDING SYSTEM VALUE VALUES(2,2,'fixture customer source','taxii','https://example.invalid/',true,false)")
    call='SELECT cti.v2_collect_taxii_page(%s)'
    denied(c,'cti_ingest_service',call,(text,),'disabled platform source denied')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    for role in ('cti_stix_validator_service','cti_tenant_reader'):
        denied(c,role,call,(text,),role+' cannot collect')
    for bad,label in [('{','invalid JSON'),('{"objects":[],"objects":[]}','duplicate JSON keys'),('{"objects":[{"type":"a","type":"b"}]}','nested duplicate keys'),('{"objects":[]}','empty page'),('{"objects":[1]}','non-object member'),('{"objects":[{}],"more":"true"}','invalid more flag'),('{"objects":[{}],"more":true}','missing next'),(json.dumps({'objects':[{}]*101}),'page over 100')]:
        denied(c,'cti_ingest_service',call,(bad,),label,'22023')
    need(S(c,'SELECT count(*) FROM cti.raw_documents')==0 and S(c,'SELECT count(*) FROM cti.collection_runs')==0 and S(c,'SELECT count(*) FROM cti.stix_ingestion_items')==0,'all rejected inputs leave no rows')
    c.execute('UPDATE cti.data_sources SET redistribution_allowed=true WHERE id=1')
    denied(c,'cti_ingest_service',call,(text,),'redistribution flag source denied'); c.execute('UPDATE cti.data_sources SET redistribution_allowed=false WHERE id=1')
    c.execute("UPDATE cti.data_sources SET source_type='stix_bundle' WHERE id=1")
    denied(c,'cti_ingest_service',call,(text,),'wrong source type denied'); c.execute("UPDATE cti.data_sources SET source_type='taxii' WHERE id=1")
    c.execute('UPDATE cti.organizations SET is_active=false WHERE id=1')
    denied(c,'cti_ingest_service',call,(text,),'inactive platform owner denied'); c.execute('UPDATE cti.organizations SET is_active=true WHERE id=1')
    c.execute('UPDATE cti.data_sources SET owner_organization_id=2 WHERE id=1')
    denied(c,'cti_ingest_service',call,(text,),'customer owner denied'); c.execute('UPDATE cti.data_sources SET owner_organization_id=1 WHERE id=1')
    a=as_role(c,'cti_ingest_service',call,(text,)); need(a['status']=='queued' and a['count']==100 and a['sha256']==sha,'real page queued through collector RPC')
    doc,run=a['document_id'],a['run_id']
    need(c.execute('SELECT source_id,run_id,raw_text,raw_payload,content_hash FROM cti.raw_documents WHERE id=%s',(doc,)).fetchone()==(1,run,text,env,sha),'exact raw and provenance retained')
    need(c.execute('SELECT source_id,status,fetched_count,processed_count FROM cti.collection_runs WHERE id=%s',(run,)).fetchone()==(1,'pending',100,0),'pending run, not falsely completed')
    rows=c.execute('SELECT item_index,candidate_payload,status,validated_at,imported_version_id FROM cti.stix_ingestion_items ORDER BY item_index').fetchall()
    need(rows==[(i,o,'queued',None,None) for i,o in enumerate(env['objects'])],'100 exact queue rows only')
    b=as_role(c,'cti_ingest_service',call,(text,)); need(b['status']=='already_queued' and b['document_id']==doc and b['run_id']==run,'exact retry reuses page and run')
    need([S(c,'SELECT count(*) FROM cti.'+t) for t in ('collection_runs','raw_documents','stix_ingestion_items')]==[1,1,100],'no duplicate run/document/items')
    for q,label in [('SELECT * FROM cti.raw_documents','raw read'),('SELECT * FROM cti.stix_ingestion_items','queue read'),("UPDATE cti.stix_ingestion_items SET status='validated' RETURNING id",'validation write'),("UPDATE cti.data_sources SET enabled=false RETURNING id",'source activation'),('SELECT cti.import_validated_stix_item(1)','import'),('SELECT * FROM cti.stix_object_versions','STIX read')]:
        denied(c,'cti_ingest_service',q,(),label+' denied')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    denied(c,'cti_ingest_service',call,(text,),'disabled source cannot even replay')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0 and S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no imported versions or publication')
    need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege('cti_ingest_service',p.oid,'EXECUTE')")==1,'collector has exactly one CTI function')
    need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege('cti_ingest_service',r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('cti_ingest_service',r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))")==0,'collector has no direct table/column ACL')

def main():
    print('CTI 31.7 | ISOLATED RETRY AND AUDIT | SCHEMA ONLY / NO LIVE WRITES',flush=True)
    text,sha,env=page(); password=getpass.getpass('PostgreSQL sifresi (postgres): ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    reportdir=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); reportdir.mkdir(parents=True,exist_ok=False)
    tmp=Path(tempfile.mkdtemp(prefix='cti317_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'; dump=tmp/'schema.backup'; localpw=secrets.token_urlsafe(40); started=False; cleanup=True
    report={'status':'incomplete','live_writes':False,'test_sql_sha256':file_hash(BASE/'31_2_collector_TEST.sql'),'page_sha256':sha,'validator_sql_sha256':file_hash(BASE/'31_3_validator_TEST.sql'),'importer_sql_sha256':file_hash(BASE/'31_4_importer_TEST.sql'),'gate_sql_sha256':file_hash(BASE/'31_5_lifecycle_gate_TEST.sql'),'lease_sql_sha256':file_hash(BASE/'31_6_leases_TEST.sql'),'retry_audit_sql_sha256':file_hash(BASE/'31_7_retry_audit_TEST.sql')}
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=password,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            need(c.execute("SELECT current_database(),current_user,current_setting('port'),current_setting('transaction_read_only'),current_setting('server_version_num')::int/10000").fetchone()==(SOURCE,'postgres','5432','on',18),'live identity and read only')
            sid=S(c,'SELECT system_identifier FROM pg_control_system()'); r,m=roledata(c)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==52 and S(c,'SELECT count(*) FROM cti.stix_object_versions')==31799 and S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled')==0,'52 tables / 31799 versions / no enabled sources')
            old_schema=schema(c); snap=S(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--schema-only','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'schema-only dump')
        del password
        dump_hash=file_hash(dump); pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def clone(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and S(c,'SHOW port')=='55432' and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated cluster identity'); return c
            except BaseException: c.close(); raise
        with clone('postgres') as c: h.prepare(c,r,m,{})
        need(file_hash(dump)==dump_hash,'schema dump hash intact')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(h.DB) as c:
            need(schema(c)==old_schema,'restored schema/ACL matches live snapshot')
            need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'schema-only clone contains no live data')
            oldfunc=c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' ORDER BY 1").fetchall()
            with c.transaction(): c.execute((BASE/'31_2_collector_TEST.sql').read_text(encoding='utf-8'))
            newfunc=c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.proname<>'v2_collect_taxii_page' ORDER BY 1").fetchall()
            need(oldfunc==newfunc,'all original function definitions unchanged')
            test(c,text,sha,env)
            with c.transaction(): c.execute((BASE/'31_3_validator_TEST.sql').read_text(encoding='utf-8'))
            from validator_fixture import test_validator
            test_validator(c,env)
            with c.transaction(): c.execute((BASE/'31_4_importer_TEST.sql').read_text(encoding='utf-8'))
            from importer_fixture import test_importer
            test_importer(c,env)
            unchanged=c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.proname NOT IN ('v2_collect_taxii_page','v2_validator_candidates','v2_list_validation_queue','v2_submit_validation','v2_import_candidates','v2_list_import_queue','v2_import_item') ORDER BY 1").fetchall()
            need(oldfunc==unchanged,'original function definitions preserved')
            with c.transaction(): c.execute((BASE/'31_5_lifecycle_gate_TEST.sql').read_text(encoding='utf-8'))
            from concurrency_fixture import test_concurrency
            test_concurrency(c,clone,h.DB,env)
            with c.transaction(): c.execute((BASE/'31_6_leases_TEST.sql').read_text(encoding='utf-8'))
            from lease_fixture import test_leases
            test_leases(c,clone,h.DB,env)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==53,'53 isolated tables')
            with c.transaction(): c.execute((BASE/'31_7_retry_audit_TEST.sql').read_text(encoding='utf-8'))
            from retry_audit_fixture import test_retry_audit
            test_retry_audit(c,env)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 isolated tables')
        report['status']='isolated_retry_audit_verified'
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: isolated folder preserved:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        else: report['status']='cleanup_unconfirmed'
        report['cleanup']=cleanup
        (reportdir/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        print('DURUM:',report['status'],'| REPORT:',reportdir,flush=True)
        print('LIMIT: schema-only fixture; no live migration, login, network fetch, production worker, scheduler or publication; expiry-based retry exhaustion only; synthetic expiry fixtures; committed event audit only (no rejected calls); no real service identity, external authenticity, automatic collision resolution, mixed admin deadlock coverage.',flush=True)
    return 0 if report['status']=='isolated_retry_audit_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
