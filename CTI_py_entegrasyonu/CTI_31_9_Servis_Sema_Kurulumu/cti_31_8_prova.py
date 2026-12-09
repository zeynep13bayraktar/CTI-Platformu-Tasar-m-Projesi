"""Full actual-data restore and isolated service rehearsal. No live writes."""
import getpass, hashlib, json, secrets, shutil, socket, sqlite3, tempfile, traceback
from pathlib import Path
from datetime import datetime
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h
from cti_v2_gecis_provasi import inventory, file_hash, need, data_fingerprints, sequences, table_columns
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


CANDIDATES=['31_2_collector_TEST.sql','31_3_validator_TEST.sql','31_4_importer_TEST.sql','31_5_lifecycle_gate_TEST.sql','31_6_leases_TEST.sql','31_7_retry_audit_TEST.sql']
REPORT_KEYS=['test_sql_sha256','validator_sql_sha256','importer_sql_sha256','gate_sql_sha256','lease_sql_sha256','retry_audit_sql_sha256']
def verify_candidates():
    prior=BASE.parent/'CTI_31_7_Hata_Audit_Provasi'/'reports'/'20261203_123712'/'report.json'
    need(prior.is_file(),'31.7 rehearsal report present')
    r=json.loads(prior.read_text(encoding='utf-8'))
    need(r['status']=='isolated_retry_audit_verified' and r['cleanup'] is True and r['live_writes'] is False,'31.7 successful rehearsal')
    for name,key in zip(CANDIDATES,REPORT_KEYS):
        need(file_hash(BASE/name)==r[key],'exact tested SQL '+name)

def baseline(c):
    need(S(c,"SELECT count(*) FROM cti.stix_object_versions")==31799,'31799 existing versions')
    need(S(c,"SELECT count(*) FROM cti.object_access_policies")==31796 and S(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed AND embargo_until IS NULL")==31796,'31796 private els policies')
    need(c.execute("SELECT v.version_id FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id) WHERE p.version_id IS NULL ORDER BY 1").fetchall()==[(4,),(5,),(6,)],'three original orphans')
    need(c.execute('SELECT id,source_type,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()==[(1,'taxii',1,False,False),(2,'stix_bundle',1,False,False),(3,'stix_bundle',1,False,False),(4,'stix_bundle',1,False,False)],'four original disabled sources')
    need(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'sole els owner')
    for t in ('users','v2_db_actor_bindings','v2_org_user_roles','user_roles','v2_common_source_reviews','v2_common_intel_approvals','organization_object_grants','taxii_release_decisions','v2_authority_custodians','v2_operator_authorizations'):
        need(S(c,'SELECT count(*) FROM cti.'+t)==0,'empty '+t)
    need(S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status IN ('queued','validated')")==0,'no pending pre-existing queue')

def exercise(c,text,sha,env):
    import copy,uuid
    from psycopg.types.json import Jsonb
    from validator_fixture import validate
    from lease_fixture import VC,VF,IC,IF,COL,VAL,IMP
    call='SELECT cti.v2_collect_taxii_page(%s)'
    for obj in env['objects']:
        needrow=c.execute("SELECT v.version_id FROM cti.stix_object_versions v JOIN cti.object_access_policies p USING(version_id) WHERE v.stix_id=%s AND v.payload=%s AND p.owner_organization_id=1 AND p.visibility='private'",(obj['id'],Jsonb(obj))).fetchall()
        if len(needrow)!=1: raise RuntimeError('actual page item not exact existing private version')
    need(True,'100 actual TAXII objects already exist exactly')
    denied(c,COL,call,(text,),'disabled real source denied')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    q=as_role(c,COL,call,(text,)); need(q['status']=='queued' and q['count']==100 and q['sha256']==sha,'actual page queued')
    b=as_role(c,COL,call,(text,)); need(b['status']=='already_queued' and b['document_id']==q['document_id'],'page retry does not duplicate')
    def drain(expected_valid,expected_rejected,expected_import):
        counts={'validated':0,'rejected':0}
        while True:
            items=as_role(c,VAL,VC,(10,300))
            if not items: break
            for w in items:
                ok,issues=validate(w['payload']); x=as_role(c,VAL,VF,(w['item_id'],w['token'],Jsonb(w['payload']),ok,Jsonb(issues))); counts[x['status']]+=1
            print('VALIDATION:',counts,flush=True)
        need(counts=={'validated':expected_valid,'rejected':expected_rejected},'expected fresh validation results')
        counts={}
        while True:
            items=as_role(c,IMP,IC,(10,300))
            if not items: break
            for w in items:
                x=as_role(c,IMP,IF,(w['item_id'],w['token'])); status=x['status']; counts[status]=counts.get(status,0)+1
            print('IMPORT:',counts,flush=True)
        need(counts==expected_import,'expected import outcomes')
    drain(100,0,{'duplicate':100})
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==31799,'duplicate page adds no versions')
    need(c.execute('SELECT status,processed_count FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()==('completed',100),'actual page run completed')
    need(S(c,'SELECT count(*) FROM cti.object_sources WHERE document_id=%s',(q['document_id'],))==100,'100 additional provenance links')
    need(S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE document_id=%s AND status='duplicate'",(q['document_id'],))==100,'all 100 queue items duplicate')
    p=copy.deepcopy(next(o for o in env['objects'] if 'name' in o and 'modified' in o)); p['id']=p['type']+'--'+str(uuid.uuid4()); ok,issues=validate(p); need(ok and not issues,'synthetic fresh fixture valid')
    q2=as_role(c,COL,call,(json.dumps({'objects':[p,{}],'more':False}),)); need(q2['status']=='queued','synthetic mixed page queued')
    drain(1,1,{'imported':1})
    need(c.execute('SELECT status,processed_count FROM cti.collection_runs WHERE id=%s',(q2['run_id'],)).fetchone()==('partial',2),'mixed page correctly partial')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==31800,'exactly one synthetic version added in clone')
    need(S(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed")==31797,'all new and original MITRE versions private')
    need(S(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'no remaining leases')
    need(S(c,'SELECT count(*) FROM cti.v2_ingest_service_events')==409,'409 committed service events')
    for role,n in [(COL,1),(VAL,3),(IMP,3)]:
        need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(role,))==n,role+' exact RPC count')
        need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))",(role,role))==0,role+' no direct ACL')
    need(as_role(c,'cti_tenant_reader','SELECT count(*) FROM cti.stix_object_versions')==0,'unbound tenant sees no STIX')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no publication')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    denied(c,COL,call,(text,),'source disabled after exercise')

def main():
    print('CTI 31.8 | ACTUAL DATA SERVICE REHEARSAL | NO LIVE WRITES',flush=True)
    verify_candidates()
    text,sha,env=page(); password=getpass.getpass('PostgreSQL sifresi (postgres): ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    reportdir=BASE.parent.parent/('CTI_31_8_Prova_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S')); reportdir.mkdir(exist_ok=False)
    need(shutil.disk_usage(tempfile.gettempdir()).free>=2*1024**3 and shutil.disk_usage(reportdir).free>=2*1024**3,'at least 2 GiB free on temporary and backup drives')
    tmp=Path(tempfile.mkdtemp(prefix='cti318_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'; dump=reportdir/'cti_platformu_vt_before_31_8.backup'; localpw=secrets.token_urlsafe(40); started=False; cleanup=True
    report={'status':'incomplete','live_writes':False,'test_sql_sha256':file_hash(BASE/'31_2_collector_TEST.sql'),'page_sha256':sha,'validator_sql_sha256':file_hash(BASE/'31_3_validator_TEST.sql'),'importer_sql_sha256':file_hash(BASE/'31_4_importer_TEST.sql'),'gate_sql_sha256':file_hash(BASE/'31_5_lifecycle_gate_TEST.sql'),'lease_sql_sha256':file_hash(BASE/'31_6_leases_TEST.sql'),'retry_audit_sql_sha256':file_hash(BASE/'31_7_retry_audit_TEST.sql')}
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=password,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            need(c.execute("SELECT current_database(),current_user,current_setting('port'),current_setting('transaction_read_only'),current_setting('server_version_num')::int/10000").fetchone()==(SOURCE,'postgres','5432','on',18),'live identity and read only')
            sid=S(c,'SELECT system_identifier FROM pg_control_system()'); r,m=roledata(c)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==52 and S(c,'SELECT count(*) FROM cti.stix_object_versions')==31799 and S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled')==0,'52 tables / 31799 versions / no enabled sources')
            baseline(c)
            old_schema=schema(c); cols=table_columns(c); need(len(cols)==52,'52 original tables captured'); before=data_fingerprints(c,cols); seq=sequences(c); snap=S(c,'SELECT pg_export_snapshot()')
            (reportdir/'role_metadata.json').write_text(json.dumps({'roles':r,'memberships':m},indent=2),encoding='utf-8')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'full database backup')
        del password
        dump_hash=file_hash(dump); report['backup_sha256']=dump_hash; print('YEDEK:',reportdir,flush=True); pwfile.write_text(localpw+'\n',encoding='ascii')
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
            baseline(c)
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'all original rows and sequences restored')
            oldfunc=c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' ORDER BY 1").fetchall()
            for name in CANDIDATES:
                with c.transaction(): c.execute((BASE/name).read_text(encoding='utf-8'))
                print('APPLIED:',name,flush=True)
            funcs=dict(c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti'").fetchall())
            need(all(funcs.get(k)==v for k,v in oldfunc),'all pre-existing function definitions preserved')
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 isolated tables')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'migration alone preserves all old rows and sequences')
            report['post_migration_schema']=schema(c)
            exercise(c,text,sha,env)
            after=data_fingerprints(c,cols)
            for t in cols:
                need(not (before[t]-after[t]),'original rows preserved: '+t)
            need(S(c,"SELECT count(*) FROM cti.data_sources WHERE enabled OR redistribution_allowed")==0,'all sources disabled after test')
        report['status']='isolated_actual_data_services_verified'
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
        print('LIMIT: actual-data isolated clone only; fresh validation on first page and synthetic fixtures; no live migration, login, network fetch, production worker, scheduler or publication; no external authenticity, collision side-channel or mixed admin deadlock coverage.',flush=True)
    return 0 if report['status']=='isolated_actual_data_services_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
