"""Local schema-only install; no real review, identity, publication or ingestion."""
from cti_30_6b_prova import (BASE,SOURCE,h,scalar,evidence,source_checks,table_columns,exercise,inventory,data_fingerprints,sequences,file_hash,need)
import getpass, hashlib, json, secrets, shutil, socket, tempfile, traceback
from pathlib import Path
from datetime import datetime
import psycopg
from psycopg import sql

EXPECTED_SHA='95140bd8fe14b528383a7170aa2122f9fe52cf38b5f6f9d92ccf3783eaa0e342'

def identity(c,db,port,sid):
    need(c.execute("SELECT current_database(),current_user,session_user,current_setting('port'),(SELECT system_identifier FROM pg_control_system())").fetchone()==(db,'postgres','postgres',str(port),sid),'identity '+db)

def quiet(c):
    c.execute('SELECT pg_stat_clear_snapshot()')
    need(scalar(c,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'")==0,'no other client sessions')
    need(scalar(c,'SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()')==0,'no prepared transactions')

def role_state(c):
    roles=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
    names=[r[0] for r in roles]
    need(set(h.ROLES)<=set(names) and not any(any(r[2:]) for r in roles),'CTI roles NOLOGIN non-elevated')
    need(scalar(c,"SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND (rolconfig IS NOT NULL OR rolconnlimit<>-1 OR rolvaliduntil IS NOT NULL)",(names,))==0,'no special role settings')
    memberships=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
    need(all(a in names and b in names for a,b,*_ in memberships),'no external role memberships')
    return roles,memberships

def adapt(body,db,port):
    if (db,port) not in ((h.DB,55432),(SOURCE,5432)): raise RuntimeError('Bad target')
    old="current_database()<>'cti_platformu_v2_test_20261202_230037' OR current_setting('port')<>'55432'"
    new=f"current_database()<>'{db}' OR current_setting('port')<>'{port}'"
    if body.count(old)!=1: raise RuntimeError('Unexpected candidate guard')
    return body.replace(old,new,1)

def final_checks(c,cols,before,seq,ids):
    need(scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==52,'52 CTI tables')
    need(data_fingerprints(c,cols)==before,'all old 51 table rows preserved (original columns)')
    need(sequences(c)==seq,'original sequences unchanged')
    need(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'els sole designated platform owner')
    need(c.execute('SELECT id,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()==[(1,1,False,False)],'source disabled / no external redistribution')
    for t in ('users','v2_db_actor_bindings','v2_org_user_roles','v2_common_source_reviews','v2_common_intel_approvals','user_roles','v2_authority_custodians','v2_operator_authorizations'):
        need(scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==28,'28 versions retained')
    need(scalar(c,"SELECT count(*) FROM cti.object_access_policies WHERE version_id=ANY(%s) AND owner_organization_id=1 AND visibility='private' AND redistribution_allowed=false",(ids,))==25,'25 private versions')
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)')==3,'three original orphans')
    need(scalar(c,"SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='cti.v2_common_source_reviews'::regclass") is True,'review registry FORCE RLS')
    need(scalar(c,"SELECT NOT has_table_privilege('cti_tenant_reader','cti.v2_common_source_reviews','SELECT') AND NOT has_function_privilege('cti_tenant_reader','cti.v2_platform_common_review(bigint)','EXECUTE')") is True,'no tenant review registry access')
    need(all(scalar(c,'SELECT cti.v2_platform_common_review(%s)',(v,)) is None for v in ids),'no active source review')
    need(all(scalar(c,'SELECT cti.stix_cross_org_marking_safe(%s)',(v,)) is False for v in ids),'original external marking still denies')
    with c.transaction(force_rollback=True):
        c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
        need(scalar(c,'SELECT cti.v2_actor_id()') is None,'unbound reader no identity')
        need(all(scalar(c,'SELECT cti.v2_can_read_version(%s)',(v,)) is False for v in ids),'unbound predicate denies')
        need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'unbound RLS denies')
        need(scalar(c,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==0,'unbound listing denies')
    need(scalar(c,'SELECT session_user')=='postgres','administrator restored')
    return {k:v for k,v in inventory(c).items() if k!='veritabani'}

def apply(c,body,db,port,sid,cols,before,seq,ids):
    identity(c,db,port,sid)
    need(scalar(c,'SHOW transaction_isolation')=='read committed','READ COMMITTED')
    c.execute(adapt(body,db,port))
    need(c.execute("UPDATE cti.organizations SET v2_platform_owner=true WHERE id=1 AND name='els' AND is_active").rowcount==1,'designated els')
    c.execute('SET CONSTRAINTS ALL IMMEDIATE')
    return final_checks(c,cols,before,seq,ids)

def main():
    print('CTI 30.6C | LOCAL SCHEMA INSTALL | NO PUBLICATION',flush=True)
    m,marking,license_text=evidence()
    candidate=BASE/'30_6_common_license_TEST.sql'
    need(file_hash(candidate)==EXPECTED_SHA==(BASE/'candidate.sha256').read_text().strip(),'exact tested SQL SHA256')
    body=candidate.read_text(encoding='utf-8'); adapt(body,SOURCE,5432)
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    if user!='postgres': raise RuntimeError('postgres required')
    password=getpass.getpass('PostgreSQL sifresi: ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    backup=BASE.parent.parent/('CTI_30_6C_Kurulum_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S'))
    backup.mkdir(exist_ok=False); dump=backup/'cti_platformu_vt_before_30_6.backup'
    report={'status':'incomplete','candidate_sha256':EXPECTED_SHA}
    temp=Path(tempfile.mkdtemp(prefix='cti306c_')); data=temp/'cluster'; pwfile=temp/'pw.txt'
    started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    def live(readonly=False):
        return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user=user,password=password,connect_timeout=8,autocommit=True,options='-c default_transaction_read_only='+('on' if readonly else 'off')+' -c lock_timeout=10000 -c statement_timeout=120000')
    try:
        with live(True) as c,c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            sid=scalar(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid)
            need(scalar(c,'SHOW transaction_read_only')=='on','source read only')
            need(scalar(c,"SELECT current_setting('server_version_num')::int")//10000==18,'source PG18')
            quiet(c); ids=source_checks(c,m); cols=table_columns(c); need(len(cols)==51,'51 original tables')
            roles,memberships=role_state(c)
            before=data_fingerprints(c,cols); seq=sequences(c); inv=inventory(c)
            snap=scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U',user,'-d',SOURCE,'--no-password','--format=custom','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'fresh full backup'); report['backup_sha256']=file_hash(dump)
            (backup/'role_metadata.json').write_text(json.dumps({'roles':roles,'memberships':memberships},indent=2),encoding='utf-8')
        print('YEDEK:',backup,flush=True)
        pwfile.write_text(localpw+'\n',encoding='ascii')
        h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',temp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def clone(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                if scalar(c,'SELECT system_identifier FROM pg_control_system()')==sid or scalar(c,'SHOW port')!='55432' or Path(scalar(c,'SHOW data_directory')).resolve()!=data.resolve(): raise RuntimeError('Wrong isolated cluster')
                return c
            except BaseException: c.close(); raise
        with clone('postgres') as c: h.prepare(c,roles,memberships,{})
        need(file_hash(dump)==report['backup_sha256'],'backup integrity before restore')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(h.DB) as c:
            clone_sid=scalar(c,'SELECT system_identifier FROM pg_control_system()')
            restored=inventory(c); need(all(restored.get(k)==v for k,v in inv.items() if k!='veritabani'),'restored inventory matches')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'all original rows and sequences restored')
            source_checks(c,m)
            with c.transaction(): expected=apply(c,body,h.DB,55432,clone_sid,cols,before,seq,ids)
            with c.transaction(): need(final_checks(c,cols,before,seq,ids)==expected,'isolated postcommit verification')
            exercise(c,ids,m,marking,license_text)
            need(data_fingerprints(c,cols)==before,'rehearsal fixture rows rolled back')
        h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop']); started=False
        report['status']='isolated_rehearsal_passed'
        print('PROVA BASARILI. Ana DB henuz degismedi. Yalniz sema ve els isareti kurulacak.',flush=True)
        if input('Kurulum icin ELS 30.6 KUR yaz: ').strip()!='ELS 30.6 KUR':
            report['status']='cancelled_no_live_writes'; return 0
        need(file_hash(dump)==report['backup_sha256'],'fresh backup intact')
        with live() as c,c.transaction():
            identity(c,SOURCE,5432,sid); quiet(c)
            need(scalar(c,"SELECT pg_try_advisory_xact_lock(hashtextextended('cti.iam.lifecycle.gate',0))") is True,'exclusive lifecycle gate')
            c.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT').format(sql.SQL(',').join(sql.Identifier('cti',t) for t in sorted(cols))))
            quiet(c)
            need(inventory(c)==inv,'source inventory unchanged since backup')
            need(role_state(c)==(roles,memberships),'source role state unchanged')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'source rows and sequences unchanged since backup')
            source_checks(c,m)
            report['status']='live_transaction_started_commit_not_confirmed'
            actual=apply(c,body,SOURCE,5432,sid,cols,before,seq,ids)
            need(actual==expected,'final inventory matches isolated rehearsal')
            need(role_state(c)==(roles,memberships),'role state unchanged')
            quiet(c)
            print('COMMIT: schema + els designation only',flush=True)
        report['status']='committed_postcheck_pending'
        with live(True) as c,c.transaction():
            identity(c,SOURCE,5432,sid)
            need(final_checks(c,cols,before,seq,ids)==expected,'live postcommit verification')
        report['status']='local_30_6_schema_verified'
        print('KURULUM BASARILI: 52 tables / els platform owner / 25 private / no review or publication',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: preserve isolated folder',temp,flush=True)
        if cleanup: shutil.rmtree(temp)
        report['isolated_cleanup']=cleanup
        (backup/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        print('DURUM:',report['status'],'| backup:',backup,flush=True)
        print('LIMIT: local schema only; no real review, identity, API license delivery, ingestion worker or publication.',flush=True)
        if report['status'] in ('live_transaction_started_commit_not_confirmed','committed_postcheck_pending'):
            print('Tekrar calistirmayin; once salt okunur durum kontrolu.',flush=True)
    return 0 if cleanup and report['status']=='local_30_6_schema_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,(RuntimeError,AssertionError)) and not str(e).startswith(('pg_dump','pg_restore','pg_ctl','initdb')) else 'See last check',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
