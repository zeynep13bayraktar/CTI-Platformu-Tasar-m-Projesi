"""Local CTI v2 migration: fresh full backup, atomic isolated rehearsal, explicit live opt-in.
No automatic rollback by restore, no human accounts, no data ingestion.
"""
from cti_v2_gecis_provasi import (BASE, SOURCE, TARGET, CATALOG, canon, need, inventory,
    table_columns, data_fingerprints, sequences, file_hash, h)
import json, hashlib, getpass, secrets, re, shutil, socket, tempfile, traceback
from pathlib import Path
from datetime import datetime
import psycopg
from psycopg import sql


def load_migrations():
    manifest=json.loads((BASE/'manifest.json').read_text(encoding='utf-8'))
    items=manifest['permanent_candidate_order']
    need(len(items)==22 and [i['order'] for i in items]==list(range(1,23)), '22 ordered reference migrations')
    result=[]
    for item in items:
        p=BASE/'sql_reference'/item['filename']
        need(file_hash(p)==item['sha256'], 'hash '+p.name)
        result.append((p.name,p.read_text(encoding='utf-8-sig')))
    return items,result


def adapted(name,body,db,port):
    if (db,port) not in ((SOURCE,5432),(TARGET,55432)):
        raise RuntimeError('Invalid target pair')
    # Exact source guard edits only; every other SQL statement remains unchanged.
    if body.count("'cti_platformu_v2_test_20261202_230037'")!=1:
        raise RuntimeError('Unexpected DB guard: '+name)
    body=body.replace("'cti_platformu_v2_test_20261202_230037'", "'"+db+"'")
    body,n=re.subn(r"(current_setting\('port'\)\s*<>\s*)'55432'",lambda m:m[1]+"'"+str(port)+"'",body)
    if n!=int(int(name.split('_')[0])==29 and not re.match(r'29_[1-6](?:[ab])?_',name)):
        raise RuntimeError('Unexpected port guard: '+name)
    if name.startswith('28_'):
        body,n1=re.subn(r'^BEGIN;\s*$', '',body,flags=re.M)
        body,n2=re.subn(r'^COMMIT;\s*$', '',body,flags=re.M)
        if (n1,n2)!=(1,1): raise RuntimeError('Unexpected transaction boundary')
    if re.search(r'^\s*(BEGIN|COMMIT|ROLLBACK)\s*;',body,re.M|re.I):
        raise RuntimeError('Unexpected transaction command: '+name)
    return body


def identity(c,db,port,sid):
    need(c.execute("SELECT current_database(), current_user, session_user, current_setting('port'), (SELECT system_identifier FROM pg_control_system())").fetchone()==(db,'postgres','postgres',str(port),sid),'target identity verified: '+db)


def quiet(c):
    c.execute('SELECT pg_stat_clear_snapshot()')
    n=c.execute("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'").fetchone()[0]
    need(n==0, 'no other target client sessions (close pgAdmin query tabs / workers)')
    need(c.execute('SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()').fetchone()[0]==0,'no prepared transactions')


def verify_final(c,cols,before):
    after=data_fingerprints(c,cols)
    for t in cols:
        need(not(before[t]-after[t]) if t in CATALOG else before[t]==after[t], 'preserved original rows: '+t)
    need(h.scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==51,'51 CTI tables')
    need(h.scalar(c,'SELECT count(*) FROM cti.roles WHERE name LIKE %s',('CTI v2 %',))==8,'eight system roles')
    for t in ('organizations','users','v2_db_actor_bindings','v2_org_user_roles','v2_authority_custodians','v2_operator_authorizations','v2_privileged_baseline_quarantine','user_roles'):
        need(h.scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
    need(h.scalar(c,'SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)')==3,'three orphan versions retained')
    versions=c.execute('SELECT version_id FROM cti.stix_object_versions ORDER BY version_id').fetchall()
    # Savepoint rollback also restores SET LOCAL SESSION AUTHORIZATION before returning.
    with c.transaction(force_rollback=True):
        c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
        need(h.scalar(c,'SELECT cti.v2_actor_id()') is None,'unbound reader no actor')
        need(all(h.scalar(c,'SELECT cti.v2_can_read_version(%s)',(v,)) is False for v, in versions),'unbound reader predicates deny')
        need(h.scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'unbound reader RLS denies')
        need(h.scalar(c,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==0,'unbound reader listing denies')
    need(h.scalar(c,'SELECT session_user')=='postgres','administrator identity restored')
    return {k:v for k,v in inventory(c).items() if k!='veritabani'}


def apply_atomic(c,db,port,sid,paths,cols,before,expected_final=None,check_quiet=False):
    identity(c,db,port,sid)
    need(h.scalar(c,'SHOW transaction_isolation')=='read committed','READ COMMITTED')
    for i,(name,body) in enumerate(paths,1):
        print(f'MIGRATION {i:02}/22: {name}',flush=True)
        c.execute(adapted(name,body,db,port))
    c.execute('SET CONSTRAINTS ALL IMMEDIATE')
    final=verify_final(c,cols,before)
    if expected_final is not None:
        diff=[k for k in expected_final if final.get(k)!=expected_final[k]]
        need(not diff,'17 final inventory sections match isolated rehearsal'+(' (changed: '+','.join(diff)+')' if diff else ''))
    if check_quiet: quiet(c)
    return final

def main():
    print('CTI v2 | LOCAL DEPLOYMENT | FRESH BACKUP + ATOMIC REHEARSAL + EXPLICIT COMMIT',flush=True)
    items,paths=load_migrations()
    # Check all guard transformations before any database connection.
    for name,body in paths:
        for db,port in ((TARGET,55432),(SOURCE,5432)): adapted(name,body,db,port)
    expected=json.loads((BASE/'expected_inventory_hashes.json').read_text(encoding='utf-8'))
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    if user!='postgres': raise RuntimeError('Expected postgres administrator')
    password=getpass.getpass('PostgreSQL sifresi: ')
    bins=h.binaries()
    need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as sock: sock.bind((h.HOST,h.PORT))
    backupdir=BASE.parent.parent/('CTI_v2_Kurulum_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S'))
    backupdir.mkdir(exist_ok=False)
    dump=backupdir/'cti_platformu_vt_before_v2.backup'
    report={'status':'incomplete','source':SOURCE,'migration_sha256':items}
    tmp=Path(tempfile.mkdtemp(prefix='cti_atomic_rehearsal_')); data=tmp/'cluster'; pwfile=tmp/'pw.txt'
    started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    def live_connection(readonly=False):
        return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user=user,password=password,connect_timeout=8,autocommit=True,options='-c default_transaction_read_only='+('on' if readonly else 'off'))
    try:
        with live_connection(True) as c, c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            sid=h.scalar(c,'SELECT system_identifier FROM pg_control_system()')
            identity(c,SOURCE,5432,sid)
            need(h.scalar(c,'SHOW transaction_read_only')=='on','backup connection read only')
            need(h.scalar(c,"SELECT current_setting('server_version_num')::int")//10000==18,'source PG18')
            quiet(c)
            need(inventory(c)==expected,'18 baseline inventory sections match')
            roles=c.execute('SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(h.ROLES),)).fetchall()
            need(len(roles)==len(h.ROLES) and not any(any(r[2:]) for r in roles),'nine dedicated NOLOGIN roles')
            rolemeta=c.execute('SELECT rolname,rolinherit,rolconnlimit,rolvaliduntil,rolconfig FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(h.ROLES),)).fetchall()
            need(all(r[2]==-1 and r[3] is None and r[4] is None for r in rolemeta),'no special CTI role settings')
            for t in ('organizations','users','user_roles','db_tenant_identities','organization_object_grants','taxii_release_decisions'):
                need(h.scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
            cols=table_columns(c); need(len(cols)==33,'33 original tables')
            before=data_fingerprints(c,cols); seq_before=sequences(c)
            report['before_counts']={t:sum(v.values()) for t,v in before.items()}
            snap=h.scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U',user,'-d',SOURCE,'--no-password','--format=custom','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'fresh full database backup')
            report['backup_sha256']=file_hash(dump)
            (backupdir/'cti_role_metadata.json').write_text(json.dumps({'roles':roles,'role_settings':rolemeta,'memberships':[]},indent=2,default=str),encoding='utf-8')
        print('YEDEK:',backupdir,flush=True)
        pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',tmp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000 -c idle_in_transaction_session_timeout=300000','-w','-t','30','start'])
        def clone(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                if h.scalar(c,'SELECT system_identifier FROM pg_control_system()')==sid or h.scalar(c,'SHOW port')!=str(h.PORT) or Path(h.scalar(c,'SHOW data_directory')).resolve()!=data.resolve(): raise RuntimeError('Isolated cluster identity mismatch')
                return c
            except BaseException: c.close(); raise
        with clone('postgres') as c: h.prepare(c,roles,[],{})
        need(file_hash(dump)==report['backup_sha256'],'backup SHA256 verified')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',TARGET,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(TARGET) as c:
            clone_sid=h.scalar(c,'SELECT system_identifier FROM pg_control_system()')
            restored=inventory(c)
            need(all(restored.get(k)==v for k,v in expected.items() if k!='veritabani'),'restored inventory matches')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq_before,'all original rows and sequence states restored')
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE')
                final=apply_atomic(c,TARGET,55432,clone_sid,paths,cols,before)
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY')
                need(verify_final(c,cols,before)==final,'isolated post-commit verification')
        h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop']); started=False
        report['atomic_rehearsal']='passed'; report['final_inventory_hashes']=final
        report['status']='rehearsal_passed_no_live_install'
        (backupdir/'kurulum_raporu.json').write_text(json.dumps(report,indent=2,default=str),encoding='utf-8')
        print('ATOMIK PROVA BASARILI. ANA VERITABANI HENUZ DEGISTIRILMEDI.',flush=True)
        print('Devam ederseniz 22 migration ana veritabaninda kalici olarak kurulacak.',flush=True)
        if input('Onay icin tam olarak cti_platformu_vt KUR yazin (diger her sey iptal): ').strip()!='cti_platformu_vt KUR':
            print('Kurulum iptal edildi; yedek saklandi.',flush=True); return 0
        need(file_hash(dump)==report['backup_sha256'],'fresh backup still intact')
        with live_connection() as c:
            report['status']='live_transaction_started_commit_not_confirmed'
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE')
                identity(c,SOURCE,5432,sid)
                c.execute("SET LOCAL lock_timeout='5s'"); c.execute("SET LOCAL statement_timeout='120s'")
                need(h.scalar(c,"SELECT pg_try_advisory_xact_lock(hashtextextended('cti.v2.local.install',0))"),'deployment advisory lock')
                quiet(c)
                c.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE').format(sql.SQL(',').join(sql.Identifier('cti',t) for t in sorted(cols))))
                need(inventory(c)==expected,'source schema unchanged since backup')
                need(data_fingerprints(c,cols)==before and sequences(c)==seq_before,'source data and sequences unchanged since backup')
                need(c.execute('SELECT rolname,rolinherit,rolconnlimit,rolvaliduntil,rolconfig FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(list(h.ROLES),)).fetchall()==rolemeta,'source role settings unchanged')
                final_live=apply_atomic(c,SOURCE,5432,sid,paths,cols,before,final,True)
                print('ANA TRANSACTION KONTROLLERI BASARILI; COMMIT.',flush=True)
            report['status']='committed_postcheck_pending'
        with live_connection(True) as c, c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY')
            identity(c,SOURCE,5432,sid)
            need(verify_final(c,cols,before)==final_live,'live post-commit verification')
        report['status']='local_install_verified'; report['migration_count']=22
        print('KURULUM BASARILI: cti_platformu_vt | 51 tables | 22 migrations',flush=True)
        print('LIMIT: local database only; no production identity, TLS, vault, full API/TAXII, or ingestion acceptance.',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: isolated folder retained:',tmp,flush=True)
        if cleanup: shutil.rmtree(tmp)
        report['isolated_cleanup']=cleanup
        (backupdir/'kurulum_raporu.json').write_text(json.dumps(report,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
        print('DURUM:',report['status'],flush=True)
        print('Yedek ve rapor korundu:',backupdir,flush=True)
        if report['status']=='live_transaction_started_commit_not_confirmed':
            print('COMMIT dogrulanmadi. Tekrar calistirmayin; once salt okunur durum kontrolu. Sequence ilerlemeleri rollback ile geri alinmaz.',flush=True)
        if report['status']=='committed_postcheck_pending':
            print('COMMIT tamamlandi fakat son kontrol eksik. Tekrar calistirmayin.',flush=True)
    return 0 if report['status']=='local_install_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('DURDU:',type(e).__name__,getattr(e,'sqlstate',None),flush=True)
        if isinstance(e,RuntimeError) and not str(e).startswith(('pg_dump','pg_restore','initdb','pg_ctl')): print(str(e),flush=True)
        for frame in traceback.extract_tb(e.__traceback__): print(Path(frame.filename).name,frame.lineno,frame.name,flush=True)
        raise SystemExit(1)
