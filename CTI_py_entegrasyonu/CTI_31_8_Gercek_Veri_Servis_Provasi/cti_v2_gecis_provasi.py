"""Full backup + isolated restore and migration rehearsal. No production writes."""
import json, hashlib, getpass, secrets, os, shutil, socket, tempfile, traceback
from pathlib import Path
from collections import Counter
from datetime import datetime
import psycopg
from psycopg import sql
from psycopg.rows import dict_row
import cti_v2_concurrency_test as h
from inventory_queries import QUERIES

BASE=Path(__file__).resolve().parent
SOURCE='cti_platformu_vt'
TARGET=h.DB
CATALOG={'roles','permissions','role_permissions'}

def canon(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),default=str)

def section_hash(rows):
    return hashlib.sha256(canon(sorted(canon(r) for r in rows)).encode()).hexdigest()

def need(condition,label):
    if not condition: raise RuntimeError(label)
    print('OK:',label,flush=True)

def inventory(c):
    with c.cursor(row_factory=dict_row) as cur:
        return {k:section_hash(cur.execute(q).fetchall()) for k,q in QUERIES.items()}

def table_columns(c):
    rows=c.execute("SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='cti' ORDER BY table_name,ordinal_position").fetchall()
    result={}
    for t,col in rows:
        if t not in ('v_latest_stix_object_versions','v_unresolved_stix_references'):
            result.setdefault(t,[]).append(col)
    return result

def data_fingerprints(c,columns):
    # Original columns only: new columns must not count as old data changes.
    # Hash every row locally, preserve duplicate counts; never print row contents.
    c.execute("SET TIME ZONE 'UTC'")
    result={}
    for t,cols in columns.items():
        q=sql.SQL('SELECT to_jsonb(r)::text FROM (SELECT {} FROM cti.{}) AS r').format(sql.SQL(',').join(map(sql.Identifier,cols)),sql.Identifier(t))
        with c.cursor() as cur:
            cur.execute(q)
            result[t]=Counter(hashlib.sha256(row[0].encode()).hexdigest() for row in cur)
    return result

def sequences(c):
    names=c.execute("SELECT sequencename FROM pg_sequences WHERE schemaname='cti' ORDER BY 1").fetchall()
    return {n:c.execute(sql.SQL('SELECT last_value,is_called FROM cti.{}').format(sql.Identifier(n))).fetchone() for n, in names}

def file_hash(path):
    hsh=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): hsh.update(block)
    return hsh.hexdigest()

def main():
    print('CTI v2 | TAM YEDEK + IZOLASYONLU GERI YUKLEME / MIGRATION PROVASI',flush=True)
    manifest=json.loads((BASE/'manifest.json').read_text(encoding='utf-8'))
    migration_paths=[]
    for item in manifest['permanent_candidate_order']:
        p=BASE/'sql_reference'/item['filename']
        if file_hash(p)!=item['sha256']: raise RuntimeError('SQL hash mismatch: '+p.name)
        migration_paths.append(p)
    need(len(migration_paths)==22,'22 reference SQL hash verified')
    expected=json.loads((BASE/'expected_inventory_hashes.json').read_text(encoding='utf-8'))
    user=input('Kaynak PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    if user!='postgres': raise RuntimeError('Expected postgres administrator')
    password=getpass.getpass('Kaynak PostgreSQL sifresi: ')
    bins=h.binaries()
    need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 client tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    # Persistent backup outside the working project; no existing files overwritten.
    backupdir=BASE.parent.parent/('CTI_v2_Gecis_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S'))
    backupdir.mkdir(exist_ok=False)
    dump=backupdir/'cti_platformu_vt_before_v2.backup'
    report={'status':'incomplete','source':SOURCE,'migration_sha256':manifest['permanent_candidate_order']}
    tmp=Path(tempfile.mkdtemp(prefix='cti_deploy_rehearsal_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'
    started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    try:
        with psycopg.connect(host=h.HOST,port=h.SOURCE_PORT,dbname=SOURCE,user=user,password=password,connect_timeout=8,options='-c default_transaction_read_only=on') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            need(h.scalar(c,'SELECT current_database()')==SOURCE and h.scalar(c,'SHOW transaction_read_only')=='on' and h.scalar(c,'SHOW port')=='5432','source database identity / read-only')
            need(h.scalar(c,"SELECT current_setting('server_version_num')::int")//10000==18,'source PG18')
            sid=h.scalar(c,'SELECT system_identifier FROM pg_control_system()')
            actual=inventory(c)
            diff=[k for k in expected if actual.get(k)!=expected[k]]
            need(not diff,'18 inventory sections match'+(' (changed: '+','.join(diff)+')' if diff else ''))
            roles=c.execute('SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(h.ROLES),)).fetchall()
            need(len(roles)==len(h.ROLES) and not any(any(r[2:]) for r in roles),'nine dedicated NOLOGIN roles / no elevated flags')
            rolemeta=c.execute('SELECT rolname,rolinherit,rolconnlimit,rolvaliduntil,rolconfig FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(h.ROLES),)).fetchall()
            need(all(r[2]==-1 and r[3] is None and r[4] is None for r in rolemeta),'no special CTI role settings')
            # No human identities or legacy assignments may be silently reclassified.
            for t in ('organizations','users','user_roles','db_tenant_identities','organization_object_grants','taxii_release_decisions'):
                need(h.scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
            cols=table_columns(c)
            need(len(cols)==33,'33 original CTI tables')
            before=data_fingerprints(c,cols); seq_before=sequences(c)
            report['before_counts']={t:sum(v.values()) for t,v in before.items()}
            snap=h.scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',h.SOURCE_PORT,'-U',user,'-d',SOURCE,'--no-password','--format=custom','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'full database backup exists')
            report['backup_sha256']=file_hash(dump)
            (backupdir/'cti_role_metadata.json').write_text(json.dumps({'roles':roles,'role_settings':rolemeta,'memberships':[],'note':'NOLOGIN CTI roles only; no password hashes. Restore requires separately managed postgres and any external cluster configuration.'},indent=2,default=str),encoding='utf-8')
        del password
        print('YEDEK:',backupdir,flush=True)
        pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink()
        started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000 -c idle_in_transaction_session_timeout=300000','-w','-t','30','start'])
        def connect(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                if h.scalar(c,'SELECT system_identifier FROM pg_control_system()')==sid or h.scalar(c,'SHOW port')!=str(h.PORT) or Path(h.scalar(c,'SHOW data_directory')).resolve()!=data.resolve(): raise RuntimeError('Isolated cluster identity mismatch')
                return c
            except BaseException: c.close(); raise
        with connect('postgres') as c: h.prepare(c,roles,[],{})
        need(file_hash(dump)==report['backup_sha256'],'backup SHA256 verified before restore')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',TARGET,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with connect(TARGET) as c:
            need(h.scalar(c,'SELECT current_database()')==TARGET,'isolated target identity')
            restored=inventory(c)
            diff=[k for k in expected if k!='veritabani' and restored.get(k)!=expected[k]]
            need(not diff,'restored inventory matches'+(' (changed: '+','.join(diff)+')' if diff else ''))
            need(data_fingerprints(c,cols)==before,'all 33 original tables restored, row content identical')
            need(sequences(c)==seq_before,'original sequence states restored')
            report['restore_verified']=True
            for i,p in enumerate(migration_paths,1):
                print(f'MIGRATION {i:02}/22: {p.name}',flush=True)
                if i==1:
                    c.execute(p.read_text(encoding='utf-8-sig')) # file has its own BEGIN/COMMIT
                else:
                    with c.transaction(): c.execute(p.read_text(encoding='utf-8-sig'))
            after=data_fingerprints(c,cols)
            for t in cols:
                if t in CATALOG:
                    need(not (before[t]-after[t]),'old catalog rows preserved: '+t)
                else:
                    need(before[t]==after[t],'original rows unchanged: '+t)
            report['after_counts']={t:sum(v.values()) for t,v in after.items()}
            need(h.scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==51,'51 CTI tables after migration')
            need(h.scalar(c,"SELECT count(*) FROM cti.roles WHERE name LIKE %s",("CTI v2 %",))==8,'eight system roles')
            for t in ('v2_db_actor_bindings','v2_org_user_roles','v2_authority_custodians','v2_operator_authorizations','v2_privileged_baseline_quarantine','user_roles'):
                need(h.scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'no artificial identities/assignments: '+t)
            need(h.scalar(c,'SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)')==3,'three orphan STIX versions preserved')
            versions=c.execute('SELECT version_id FROM cti.stix_object_versions ORDER BY version_id').fetchall()
            with c.transaction():
                c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
                need(h.scalar(c,'SELECT cti.v2_actor_id()') is None,'unbound role no identity')
                need(all(h.scalar(c,'SELECT cti.v2_can_read_version(%s)',(v,)) is False for v, in versions),'unbound role cannot read existing versions')
                need(h.scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'unbound role direct RLS denies all existing versions')
                need(h.scalar(c,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==0,'unbound role listing denies all existing versions')
            report['status']='rehearsal_passed'
            report['migration_count']=22
        print('PROVA BASARILI: 22 migration, restore and old data preservation.',flush=True)
        print('LIMIT: production install not executed; source maintenance and production auth still required.',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: isolated folder retained:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['isolated_cleanup']=cleanup
        if not cleanup: report['status']='cleanup_unconfirmed'
        (backupdir/'prova_raporu.json').write_text(json.dumps(report,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
        print('Yedek ve rapor korundu:',backupdir,flush=True)
        print('Ana veritabanina migration uygulanmadi.',flush=True)
    return 0 if report['status']=='rehearsal_passed' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('DURDU:',type(e).__name__,getattr(e,'sqlstate',None),flush=True)
        # Only controlled labels, no DB contents or subprocess output.
        if isinstance(e,RuntimeError) and not str(e).startswith(('pg_dump','pg_restore','initdb','pg_ctl')): print(str(e),flush=True)
        for frame in traceback.extract_tb(e.__traceback__): print(Path(frame.filename).name,frame.lineno,frame.name,flush=True)
        raise SystemExit(1)
