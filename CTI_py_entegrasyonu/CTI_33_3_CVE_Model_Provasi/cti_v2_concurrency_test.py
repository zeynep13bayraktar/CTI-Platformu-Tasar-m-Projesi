"""Local defensive tests. Never execute migrations against the source cluster."""
import concurrent.futures
import getpass
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

DB = 'cti_platformu_v2_test_20261202_230037'
HOST = '127.0.0.1'
SOURCE_PORT = 5432
PORT = 55432
BASE = Path(__file__).resolve().parent
ROLES = ('cti_audit_function_owner','cti_audit_writer','cti_ingest_service',
         'cti_security_function_owner','cti_stix_validator_service','cti_taxii_export_service',
         'cti_taxii_function_owner','cti_tenant_reader','cti_validation_function_owner')
CATALOG = {'roles': ('id','name','description'), 'permissions': ('id','code','description'),
           'role_permissions': ('role_id','permission_id')}
MIGRATIONS = ['29_1_paylasim_rpc_TEST.sql','29_2_ortak_istihbarat_rpc_TEST.sql',
              '29_3_authorized_members_rpc_TEST.sql','29_4_marking_rpc_TEST.sql',
              '29_5a_iam_rpc_TEST.sql','29_5b_iam_members_groups_rpc_TEST.sql','29_6_taxii_rpc_TEST.sql','29_7b2d_group_revision_lock_TEST.sql','29_8a_foreign_group_consent_TEST.sql','29_9b_account_lifecycle_TEST.sql','29_9c_custom_role_catalog_TEST.sql','29_10b_privileged_roles_TEST.sql']

def scalar(c,q,args=()):
    return c.execute(q,args).fetchone()[0]

def binaries():
    names=('pg_dump','pg_restore','pg_ctl','initdb')
    candidates=[]
    if os.getenv('CTI_PG_BIN'): candidates.append(Path(os.environ['CTI_PG_BIN']))
    if os.name=='nt':
        candidates.append(Path(os.environ.get('ProgramFiles',r'C:\Program Files'))/'PostgreSQL'/'18'/'bin')
    found=shutil.which('pg_dump')
    if found: candidates.append(Path(found).parent)
    ext='.exe' if os.name=='nt' else ''
    for folder in candidates:
        result={n:str(folder/(n+ext)) for n in names}
        if all(Path(p).is_file() for p in result.values()):
            return result
    raise RuntimeError('PostgreSQL 18 bin klasoru bulunamadi. CTI_PG_BIN degiskenini ayarlayin.')

def command(argv, password=None, timeout=120):
    env={k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
    if password is not None: env['PGPASSWORD']=password
    args=[str(a) for a in argv]
    name=Path(args[0]).stem.lower()
    print('ISLEM:',name, args[-1] if name=='pg_ctl' else '',flush=True)
    if name=='pg_ctl':
        # A Windows server child may inherit the capture pipe. Use a regular file
        # in the temporary cluster directory, so subprocess.run need not wait for EOF.
        data_dir=Path(args[args.index('-D')+1])
        capture=data_dir.parent/('pg_ctl_'+args[-1]+'.log')
        with capture.open('wb') as out:
            p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,stdout=out,
                             stderr=subprocess.STDOUT,timeout=timeout)
        output=capture.read_bytes().decode('utf-8',errors='replace')
    else:
        p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',timeout=timeout)
        output=p.stdout
    if p.returncode: raise RuntimeError(Path(args[0]).name+': '+output[-3500:])
    print('OK:',name, args[-1] if name=='pg_ctl' else '',flush=True)
    return output

def source_snapshot(user,password,bins,dump):
    with psycopg.connect(host=HOST,port=SOURCE_PORT,dbname=DB,user=user,password=password,
                        options='-c default_transaction_read_only=on',connect_timeout=8) as c:
        if scalar(c,'SELECT current_database()')!=DB or scalar(c,'SHOW transaction_read_only')!='on':
            raise RuntimeError('Kaynak guvenlik kontrolu basarisiz')
        if scalar(c,"SELECT current_setting('server_version_num')::int")//10000 !=18:
            raise RuntimeError('PostgreSQL 18 gerekli')
        sid=scalar(c,'SELECT system_identifier FROM pg_control_system()')
        roles=c.execute('SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE rolname=ANY(%s)',(list(ROLES),)).fetchall()
        if len(roles)!=len(ROLES) or any(any(r[2:]) for r in roles):
            raise RuntimeError('Kaynak roller beklenen sinirli rollerden farkli; durdu')
        memberships=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) AND b.rolname=ANY(%s)',(list(ROLES),list(ROLES))).fetchall()
        rows={t:c.execute(sql.SQL('SELECT {} FROM cti.{} ORDER BY 1,2').format(sql.SQL(',').join(map(sql.Identifier,cols)),sql.Identifier(t))).fetchall() for t,cols in CATALOG.items()}
        count=scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")
        if count!=43 or scalar(c,"SELECT to_regprocedure('cti.v2_grant_org_read(bigint,bigint,timestamptz,text,uuid)') IS NULL") is not True:
            raise RuntimeError('Beklenen migration 28 tabani bulunamadi')
        # Only definitions, no table data. Keep ownership and ACLs.
        command([bins['pg_dump'],'-h',HOST,'-p',SOURCE_PORT,'-U',user,'-d',DB,'--no-password','--schema-only','-Fc','-f',dump],password)
    print('OK: kaynak test DB salt okunur; sema ve RBAC katalogu alindi.')
    return sid,roles,memberships,rows

def prepare(c,roles,memberships,rows):
    for name,inherit,*_ in roles:
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS {}').format(sql.Identifier(name),sql.SQL('INHERIT' if inherit else 'NOINHERIT')))
    for parent,member,admin,inherit,setopt in memberships:
        c.execute(sql.SQL('GRANT {} TO {} WITH ADMIN {}, INHERIT {}, SET {}').format(sql.Identifier(parent),sql.Identifier(member),sql.SQL(str(admin).upper()),sql.SQL(str(inherit).upper()),sql.SQL(str(setopt).upper())))
    c.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(DB)))

def seed(c,rows):
    with c.transaction():
        for table,cols in CATALOG.items():
            q=sql.SQL('INSERT INTO cti.{} ({}) OVERRIDING SYSTEM VALUE VALUES ({})').format(sql.Identifier(table),sql.SQL(',').join(map(sql.Identifier,cols)),sql.SQL(',').join([sql.Placeholder() for _ in cols]))
            with c.cursor() as cur: cur.executemany(q,rows[table])
        for table in ('roles','permissions'):
            c.execute(sql.SQL('SELECT setval(%s, coalesce(max(id),1), count(*)>0) FROM cti.{}').format(sql.Identifier(table)),('cti.'+table+'_id_seq',))
        for table in ('users','stix_objects','raw_documents','data_sources','v2_db_actor_bindings'):
            if scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(table)))!=0:
                raise RuntimeError('Sentetik olmayan veri bulundu: '+table)
        for name in MIGRATIONS: c.execute((BASE/name).read_text(encoding='utf-8'))
    print('OK: izole cluster katalogu hazir; uygulanan migration sayisi:', len(MIGRATIONS))

def fixture(c, suffix=""):
    def org(n): return scalar(c,'INSERT INTO cti.organizations(name) VALUES(%s) RETURNING id',(n+suffix,))
    a,b=org('Fixture A'),org('Fixture B')
    def user(n,oid,role_name):
        uid=scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(oid,n+suffix+'@example.invalid','test:'+n+suffix))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,oid))
        c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(uid,oid,role_name))
        role='cti_b2_'+n+suffix
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(role,uid))
        return uid,role
    au,ar=user('admin_a',a,'CTI v2 Org Administrator'); au2,ar2=user('admin_a2',a,'CTI v2 Org Administrator'); bu,br=user('viewer_b',b,'CTI v2 Viewer')
    src=scalar(c,'INSERT INTO cti.data_sources(name,source_type,owner_organization_id,redistribution_allowed,license_info,enabled,created_at,config) VALUES(%s,%s,%s,true,%s,true,now(),%s) RETURNING id',('Fixture source'+suffix,'test',a,'Fixture license',Jsonb({})))
    root=scalar(c,'INSERT INTO cti.taxii_api_roots(path,title) VALUES(%s,%s) RETURNING id',('/fixture'+suffix,'Fixture root'))
    col=uuid.uuid4(); c.execute('INSERT INTO cti.taxii_collections(id,api_root_id,owner_organization_id,title) VALUES(%s,%s,%s,%s)',(col,root,a,'Fixture collection'))
    c.execute('INSERT INTO cti.collection_permissions(collection_id,organization_id,can_read,can_write) VALUES(%s,%s,true,false)',(col,b))
    def version(n):
        sid='attack-pattern--'+str(uuid.uuid4()); dt='2026-01-01T00:00:00Z'
        c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'attack-pattern'))
        v=scalar(c,'INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'attack-pattern',Jsonb(dict(type='attack-pattern',spec_version='2.1',id=sid,name=n,created=dt,modified=dt)),dt,dt))
        c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'shared',true)",(v,a))
        c.execute('INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read) VALUES(%s,%s,true)',(v,b))
        doc=scalar(c,'INSERT INTO cti.raw_documents(source_id,raw_text,fetched_at) VALUES(%s,%s,now()) RETURNING id',(src,'Synthetic raw document '+n))
        c.execute('INSERT INTO cti.object_sources(version_id,document_id,extraction_method,extracted_at) VALUES(%s,%s,%s,now())',(v,doc,'test_review'))
        c.execute('INSERT INTO cti.taxii_collection_objects(collection_id,version_id) VALUES(%s,%s)',(col,v))
        return v
    return a,b,au,ar,au2,ar2,br,col,[version(n) for n in ('revoke-first','approve-first','snapshot-rc','snapshot-rr')]

def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    passes=0; findings=[]
    def check(label,actual,expected):
        nonlocal passes
        if actual==expected: passes+=1; print('OK:',label)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual)
    def actor(role):
        x=connect(DB)
        x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        return x
    approve='SELECT cti.v2_approve_taxii_release(%s,%s,%s,%s,%s,%s)'
    revoke='SELECT cti.v2_revoke_org_grant(%s,%s,%s)'
    def ap(v,rid): return (col,v,b,datetime.now(timezone.utc)+timedelta(days=1),'Synthetic review',rid)
    def rv(v,rid): return (v,b,rid)
    def candidate(v): return scalar(c,'SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,v,b))
    def audits(rid): return scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(rid,))
    def run_second(x,q,args):
        try:
            x.execute('BEGIN'); x.execute(q,args); x.execute('COMMIT'); return 'COMMIT'
        except psycopg.Error as e:
            x.execute('ROLLBACK'); return e.sqlstate
    def race(v,first_approve):
        rid1,rid2=uuid.uuid4(),uuid.uuid4()
        q1,args1,q2,args2=(approve,ap(v,rid1),revoke,rv(v,rid2)) if first_approve else (revoke,rv(v,rid1),approve,ap(v,rid2))
        with actor(ar) as x,actor(ar2) as y,concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            xpid,ypid=x.info.backend_pid,y.info.backend_pid
            x.execute('BEGIN'); x.execute(q1,args1)
            fut=pool.submit(run_second,y,q2,args2)
            blocked=False
            try:
                until=time.monotonic()+5
                while time.monotonic()<until and not fut.done():
                    if scalar(c,'SELECT %s=ANY(pg_blocking_pids(%s))',(xpid,ypid)):
                        blocked=True; break
                    time.sleep(.05)
            finally: x.execute('COMMIT')
            result=fut.result(timeout=20)
        prefix='onay once' if first_approve else 'iptal once'
        check(prefix+' ikinci baglanti kilit bekledi',blocked,True)
        check(prefix+' ikinci islem sonucu',result,'COMMIT' if first_approve else '42501')
        check(prefix+' son TAXII aday',candidate(v),False)
        check(prefix+' ilk audit',audits(rid1),1)
        check(prefix+' ikinci audit',audits(rid2),1 if first_approve else 0)
    race(vs[0],False); race(vs[1],True)
    def read(x,v):
        return (scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    for v,isolation in zip(vs[2:],('READ COMMITTED','REPEATABLE READ')):
        with actor(br) as reader,actor(ar) as writer:
            reader.execute('BEGIN ISOLATION LEVEL '+isolation)
            check(isolation+' ilk erisim',read(reader,v),(True,True,True))
            writer.execute(revoke,rv(v,uuid.uuid4()))
            after=read(reader,v)
            if isolation=='READ COMMITTED': check(isolation+' commit sonrasi erisim',after,(False,False,False))
            else:
                print('SINIR: REPEATABLE READ eski snapshot sonucu:',after,'| API yeni request icin yeni transaction zorunlu.')
                if any(after): findings.append('REPEATABLE READ eski snapshot erisimi: API izolasyon ve oturum siniri gerekli')
            reader.execute('COMMIT')
            check(isolation+' yeni transaction erisim',read(reader,v),(False,False,False))
    print('29.7B2A:',passes,'kontrol gecti;',len(findings),'bulgu/sinir.')
    for f in findings: print('-',f)
    return findings

def main():
    print('30.6 | kaynak TEST DB 5432 salt okunur | sentetik ayri cluster 55432')
    user=input('Kaynak PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    password=getpass.getpass('Kaynak PostgreSQL sifresi: ')
    if user!='postgres': raise RuntimeError('Bu ilk ortam testi mevcut postgres sahipligi ile sinirli.')
    bins=binaries()
    if ' 18.' not in command([bins['pg_dump'],'--version']): raise RuntimeError('PostgreSQL 18 araclari gerekli')
    with socket.socket() as s: s.bind((HOST,PORT))
    temp=Path(tempfile.mkdtemp(prefix='cti_b2a_')); data=temp/'cluster'; dump=temp/'schema.dump'; log=temp/'postgres.log'; pwfile=temp/'pw.txt'
    started=False; localpw=secrets.token_urlsafe(36); safe_cleanup=True
    try:
        sid,roles,mem,rows=source_snapshot(user,password,bins,dump)
        pwfile.write_text(localpw+'\n',encoding='ascii')
        command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink()
        # No source service manipulation. pg_ctl is directed exclusively to a new private data directory.
        started=True
        command([bins['pg_ctl'],'-D',data,'-l',log,'-o',f'-p {PORT} -h {HOST} -c statement_timeout=15000 -c lock_timeout=10000 -c idle_in_transaction_session_timeout=30000','-w','-t','30','start'])
        def connect(db):
            x=psycopg.connect(host=HOST,port=PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                if scalar(x,'SELECT system_identifier FROM pg_control_system()')==sid or scalar(x,'SHOW port')!=str(PORT) or Path(scalar(x,'SHOW data_directory')).resolve()!=data.resolve():
                    raise RuntimeError('Izole cluster kimligi dogrulanamadi')
                return x
            except BaseException: x.close(); raise
        print('ISLEM: izole cluster kimligi ve rol kurulumu',flush=True)
        with connect('postgres') as c: prepare(c,roles,mem,rows)
        print('OK: izole cluster rolleri ve DB olusturuldu',flush=True)
        command([bins['pg_restore'],'-h',HOST,'-p',PORT,'-U','postgres','-d',DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw)
        with connect(DB) as c:
            print('ISLEM: test migrationlari',flush=True)
            seed(c,rows)
            print('ISLEM: sentetik fixture',flush=True)
            with c.transaction(): fx=fixture(c)
            print('OK: sentetik fixture commit edildi',flush=True)
            findings=tests(connect,c,fx)
        print('KABUL:', 'BULGU/SINIR VAR; tam kabul degil.' if findings else 'Bu sinirli test kapsami basarili; tam kabul degil.')
        return 2 if findings else 0
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception as e:
                safe_cleanup=False; print('Izole cluster durdurma dogrulanamadi:',e)
        if safe_cleanup:
            shutil.rmtree(temp); print('OK: gecici cluster ve sema dosyasi kaldirildi.')
        else: print('Gecici klasor korundu (elle silmeden once sureci kontrol edin):',temp)
        print('Kaynak 5432 sunucusuna migration uygulanmadi.')

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,str(exc)); raise SystemExit(1)
