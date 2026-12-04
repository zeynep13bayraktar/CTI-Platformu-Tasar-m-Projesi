"""Install only previously rehearsed service schema, atomically, after fresh restore."""
import getpass, hashlib, json, secrets, shutil, socket, tempfile, traceback
from datetime import datetime
from pathlib import Path
import psycopg
from psycopg import sql
from cti_31_8_prova import (h,S,SOURCE,BASE,CANDIDATES,REPORT_KEYS,schema,baseline,as_role,need,file_hash,inventory,table_columns,data_fingerprints,sequences)
PRIOR=BASE.parent.parent/'CTI_31_8_Prova_Yedegi_20261203_124200'/'report.json'
NEW_ROLES={'cti_v2_collector_rpc_owner','cti_v2_importer_rpc_owner','cti_v2_import_service','cti_v2_ingest_finalizer_owner'}
NEW_TABLES={'v2_ingest_work_leases','v2_ingest_service_events'}

def identity(c,db,port,sid):
    need(c.execute("SELECT current_database(),current_user,session_user,current_setting('port'),(SELECT system_identifier FROM pg_control_system()),current_setting('server_version_num')::int/10000").fetchone()==(db,'postgres','postgres',str(port),sid,18),'identity '+db)

def quiet(c):
    c.execute('SELECT pg_stat_clear_snapshot()')
    need(S(c,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'")==0,'no other client sessions')
    need(S(c,'SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()')==0,'no prepared transactions')

def roles(c,n):
    r=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
    names=[x[0] for x in r]
    need(len(r)==n and set(h.ROLES)<=set(names) and not any(any(x[2:]) for x in r),f'{n} NOLOGIN non-elevated CTI roles')
    need(S(c,"SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND (rolconfig IS NOT NULL OR rolconnlimit<>-1 OR rolvaliduntil IS NOT NULL)",(names,))==0,'no custom role settings')
    need(S(c,'SELECT count(*) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole WHERE r.rolname=ANY(%s)',(names,))==0,'no database-specific CTI role settings')
    m=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
    need(not m,'no CTI role memberships'); return r,m

def adapt(body,db,port):
    need((db,port) in ((h.DB,h.PORT),(SOURCE,5432)),'allowed migration target')
    a="current_database() <> '"+h.DB+"'"; b="current_setting('port') <> '55432'"
    if body.count(a)!=1 or body.count(b)!=1 or body.count(h.DB)!=1 or body.count('55432')!=1: raise RuntimeError('unexpected SQL target guard')
    return body.replace(a,"current_database() <> '"+db+"'",1).replace(b,"current_setting('port') <> '"+str(port)+"'",1)

def funcs(c):
    return dict(c.execute("SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti'").fetchall())

def acl_extra(c):
    # NULL ACL means built-in defaults, not zero privileges. Preserve grantor,
    # grantee, object, privilege and grant option. Empty explicit ACL stays empty.
    return {
      'column_acl': c.execute("""SELECT c.relname,a.attname,pg_get_userbyid(x.grantor),
        CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,
        x.privilege_type,x.is_grantable
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid
        CROSS JOIN LATERAL aclexplode(coalesce(a.attacl,acldefault('c',c.relowner))) x
        WHERE n.nspname='cti' AND c.relkind IN ('r','p','v','m','f')
        AND a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2,3,4,5,6""").fetchall(),
      'relation_acl': c.execute("""SELECT c.relname,pg_get_userbyid(x.grantor),
        CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,
        x.privilege_type,x.is_grantable
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault(
            (CASE WHEN c.relkind='S' THEN 's' ELSE 'r' END)::"char",c.relowner))) x
        WHERE n.nspname='cti' AND c.relkind IN ('r','p','v','m','f','S') ORDER BY 1,2,3,4,5""").fetchall(),
      'schema_acl': c.execute("""SELECT pg_get_userbyid(x.grantor),
        CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,
        x.privilege_type,x.is_grantable FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) x
        WHERE n.nspname='cti' ORDER BY 1,2,3,4""").fetchall(),
      'relation_owners': c.execute("""SELECT c.relname,c.relkind::text,pg_get_userbyid(c.relowner)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti'
        AND c.relkind IN ('r','p','v','m','f','S') ORDER BY 1,2,3""").fetchall(),
      'schema_owner': c.execute("SELECT nspname,pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='cti'").fetchall(),
    }

def diff_inventory(expected,actual):
    return {k:{'expected':expected.get(k),'actual':actual.get(k)} for k in sorted(set(expected)|set(actual)) if expected.get(k)!=actual.get(k)}

def diff_acl(expected,actual):
    from collections import Counter
    result={}
    for k in sorted(set(expected)|set(actual)):
        a,b=Counter(expected.get(k,[])),Counter(actual.get(k,[]))
        if a!=b:
            result[k]={'missing':list((a-b).elements()),'extra':list((b-a).elements())}
    return result

def checked_restore(c,inv,oldacl,report,backup):
    actual=inventory(c); a=acl_extra(c)
    invdiff=diff_inventory({k:v for k,v in inv.items() if k!='veritabani'},
                           {k:v for k,v in actual.items() if k!='veritabani'})
    acldiff=diff_acl(oldacl,a)
    if invdiff or acldiff:
        report['restore_inventory_differences']=invdiff
        report['restore_acl_differences']=acldiff
        path=backup/'restore_differences.json'
        path.write_text(json.dumps({'inventory':invdiff,'acl':acldiff},indent=2,ensure_ascii=False),encoding='utf-8')
        print('INVENTORY DIFFERENCES:',sorted(invdiff),flush=True)
        for k,v in acldiff.items():
            print('ACL DIFFERENCE:',k,'missing:',len(v['missing']),'extra:',len(v['extra']),flush=True)
            for kind in ('missing','extra'):
                for row in v[kind][:5]: print(' ',kind,repr(row),flush=True)
        print('DIAGNOSTIC:',path,flush=True)
    need(not invdiff,'restored inventory matches')
    need(not acldiff,'restored normalized ACLs and owners match')

def verify(c,cols,before,seq,oldroles,oldfunc,expected):
    need(set(table_columns(c))==set(cols)|NEW_TABLES,'54 CTI tables including only two new service tables')
    need(data_fingerprints(c,cols)==before,'all 52 original table rows unchanged')
    need(sequences(c)==seq,'all original sequences unchanged')
    baseline(c)
    rr,mm=roles(c,26)
    need([x for x in rr if x[0] not in NEW_ROLES]==oldroles[0] and set(x[0] for x in rr)-set(x[0] for x in oldroles[0])==NEW_ROLES,'original roles preserved; four new dedicated roles')
    ff=funcs(c); need(all(ff.get(k)==v for k,v in oldfunc.items()),'all pre-existing function definitions unchanged')
    for t in sorted(NEW_TABLES):
        need(S(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
        need(S(c,"SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid=%s::regclass",('cti.'+t,)) is True,t+' FORCE RLS')
    for role,n in [('cti_ingest_service',1),('cti_stix_validator_service',3),('cti_v2_import_service',3)]:
        need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(role,))==n,role+' exact RPC count')
        need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))",(role,role))==0,role+' no direct ACL')
    need(as_role(c,'cti_tenant_reader','SELECT count(*) FROM cti.stix_object_versions')==0,'unbound tenant RLS denies all')
    need(as_role(c,'cti_tenant_reader','SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==0,'unbound tenant listing denies all')
    actual_schema=schema(c)
    differences=diff_inventory(expected,actual_schema)
    if differences: print('31.8 SCHEMA DIFFERENCES:',json.dumps(differences),flush=True)
    need(not differences,'schema inventory matches successful 31.8 rehearsal')
    return acl_extra(c)

def main():
    print('CTI 31.9 FIX1 | LOCAL SERVICE SCHEMA INSTALL | NO WORKER / NO PUBLICATION',flush=True)
    need(PRIOR.is_file(),'31.8 successful local report exists')
    prior=json.loads(PRIOR.read_text(encoding='utf-8'))
    need(prior['status']=='isolated_actual_data_services_verified' and prior['cleanup'] is True and prior['live_writes'] is False,'31.8 actual-data rehearsal verified')
    bodies=[]; hashes={}
    for name,key in zip(CANDIDATES,REPORT_KEYS):
        path=BASE/name; hashes[name]=file_hash(path); need(hashes[name]==prior[key],'exact tested candidate '+name); bodies.append(path.read_text(encoding='utf-8'))
    expected=prior['post_migration_schema']; need(set(expected)==set(schema_keys()),'complete prior schema reference')
    for b in bodies: adapt(b,SOURCE,5432)
    pw=getpass.getpass('PostgreSQL sifresi (postgres): '); bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    backup=BASE.parent.parent/('CTI_31_9_Kurulum_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S')); backup.mkdir(exist_ok=False)
    dump=backup/'cti_platformu_vt_before_31_9.backup'; report={'status':'incomplete_no_live_writes','candidate_sha256':hashes,'prior_report_sha256':file_hash(PRIOR)}
    tmp=Path(tempfile.mkdtemp(prefix='cti319_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'; localpw=secrets.token_urlsafe(40); started=False; cleanup=True
    def live(ro):
        return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,autocommit=True,connect_timeout=8,options='-c default_transaction_read_only='+('on' if ro else 'off')+' -c statement_timeout=120000 -c lock_timeout=10000')
    try:
        need(shutil.disk_usage(tmp).free>=2*1024**3 and shutil.disk_usage(backup).free>=2*1024**3,'at least 2 GiB free on backup and temporary drives')
        with live(True) as c,c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid); quiet(c)
            need(S(c,'SHOW transaction_read_only')=='on','source read only'); baseline(c); oldroles=roles(c,22); cols=table_columns(c); need(len(cols)==52,'52 original tables'); before=data_fingerprints(c,cols); seq=sequences(c); inv=inventory(c); oldfunc=funcs(c); oldacl=acl_extra(c)
            snap=S(c,'SELECT pg_export_snapshot()'); h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],pw,timeout=300); need(dump.stat().st_size>0,'fresh full backup')
            report['backup_sha256']=file_hash(dump); (backup/'role_metadata.json').write_text(json.dumps({'roles':oldroles[0],'memberships':oldroles[1]},indent=2),encoding='utf-8')
        print('YEDEK:',backup,flush=True); pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)]); pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def clone(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                need(S(c,'SELECT system_identifier FROM pg_control_system()')!=sid and S(c,'SHOW port')==str(h.PORT) and Path(S(c,'SHOW data_directory')).resolve()==data.resolve(),'isolated identity'); return c
            except BaseException: c.close(); raise
        with clone('postgres') as c: h.prepare(c,*oldroles,{})
        need(file_hash(dump)==report['backup_sha256'],'backup hash before restore'); h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(h.DB) as c:
            checked_restore(c,inv,oldacl,report,backup); need(data_fingerprints(c,cols)==before and sequences(c)==seq,'all original rows and sequences restored')
            with c.transaction():
                for name,b in zip(CANDIDATES,bodies): c.execute(adapt(b,h.DB,h.PORT)); print('APPLIED ISOLATED:',name,flush=True)
                c.execute('SET CONSTRAINTS ALL IMMEDIATE'); targetacl=verify(c,cols,before,seq,oldroles,oldfunc,expected)
            with c.transaction(): need(verify(c,cols,before,seq,oldroles,oldfunc,expected)==targetacl,'isolated postcommit verification')
        h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop']); started=False
        report['status']='fresh_restore_and_schema_verified_no_live_writes'; print('PROVA BASARILI. Ana DB degismedi. Yalniz servis semasi kurulacak.',flush=True)
        if input('Kurulum icin ELS 31.9 KUR yaz: ').strip()!='ELS 31.9 KUR': report['status']='cancelled_no_live_writes'; return 0
        need(file_hash(dump)==report['backup_sha256'],'fresh backup intact')
        with live(False) as c,c.transaction():
            identity(c,SOURCE,5432,sid); quiet(c); need(S(c,"SELECT pg_try_advisory_xact_lock(hashtextextended('cti.iam.lifecycle.gate',0))") is True and S(c,'SELECT pg_try_advisory_xact_lock(3102,1)') is True,'exclusive lifecycle gates')
            c.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT').format(sql.SQL(',').join(sql.Identifier('cti',t) for t in sorted(cols)))); quiet(c)
            need(inventory(c)==inv and acl_extra(c)==oldacl and funcs(c)==oldfunc and roles(c,22)==oldroles,'live schema and role state unchanged since backup'); need(data_fingerprints(c,cols)==before and sequences(c)==seq,'live rows and sequences unchanged since backup'); baseline(c)
            report['status']='live_transaction_started_commit_not_confirmed'
            for name,b in zip(CANDIDATES,bodies): c.execute(adapt(b,SOURCE,5432)); print('APPLIED LIVE:',name,flush=True)
            c.execute('SET CONSTRAINTS ALL IMMEDIATE'); need(verify(c,cols,before,seq,oldroles,oldfunc,expected)==targetacl,'live ACL matches fresh isolated rehearsal'); quiet(c); print('COMMIT: six schema migrations only',flush=True)
        report['status']='committed_postcheck_pending'
        with live(True) as c,c.transaction():
            identity(c,SOURCE,5432,sid); need(verify(c,cols,before,seq,oldroles,oldfunc,expected)==targetacl,'live postcommit verification')
        report['status']='local_31_9_service_schema_verified'; print('KURULUM BASARILI: 54 tables / 31799 versions / 31796 private / no login or activation',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: isolated folder preserved:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['cleanup']=cleanup; (backup/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8'); print('DURUM:',report['status'],'| backup:',backup,flush=True)
        print('LIMIT: schema only; no worker login, source activation, network, scheduler, publication; external authenticity, collision side-channel, mixed admin deadlock coverage unresolved.',flush=True)
        if report['status'] in ('live_transaction_started_commit_not_confirmed','committed_postcheck_pending'): print('Tekrar calistirmayin; once salt okunur durum kontrolu.',flush=True)
    return 0 if cleanup and report['status']=='local_31_9_service_schema_verified' else 1

def schema_keys():
    from cti_31_8_prova import SCHEMA_KEYS
    return SCHEMA_KEYS

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
