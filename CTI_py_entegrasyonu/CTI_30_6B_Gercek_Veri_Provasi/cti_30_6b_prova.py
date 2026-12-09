"""Read-only source, actual-data isolated rehearsal, synthetic approvals only."""
import getpass, hashlib, json, secrets, shutil, socket, tempfile, traceback, uuid
from pathlib import Path
from datetime import datetime, timezone, timedelta
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from cti_v2_gecis_provasi import inventory, data_fingerprints, sequences, file_hash, need
from tracked_fixture import assign

BASE=Path(__file__).resolve().parent
SOURCE='cti_platformu_vt'
REF='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168'
LICENSE_URL='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt'

def scalar(c,q,args=()): return h.scalar(c,q,args)

def evidence():
    folder=BASE.parent/'CTI_30_5_Lisans_Kanitlari'/'evidence'/'20261203T033914065110Z'
    m=json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
    need(m['source_id']==1 and m['owner']=='els' and m['review_status']=='pending' and m['publication_allowed'] is False and m['external_distribution_allowed'] is False and m['license_evidence_url']==LICENSE_URL,'pending evidence manifest')
    names=('marking_taxii.json','marking.json','LICENSE.txt','license_response_metadata.json')
    for name in names: need(file_hash(folder/name)==m['sha256'][name],'evidence SHA256 '+name)
    marking=json.loads((folder/'marking.json').read_text(encoding='utf-8'))
    raw=json.loads((folder/'marking_taxii.json').read_text(encoding='utf-8'))
    need(raw['objects']==[marking] and marking['id']==REF and marking['definition_type']=='statement' and marking['type']=='marking-definition' and marking['spec_version']=='2.1','original marking definition')
    # Decode bytes rather than read_text: preserve CRLF if present.
    license_text=(folder/'LICENSE.txt').read_bytes().decode('utf-8')
    need(bool(license_text.strip()) and hashlib.sha256(license_text.encode()).hexdigest()==m['sha256']['LICENSE.txt'],'exact license text retained')
    need(len(m['version_ids'])==25 and len(set(m['version_ids']))==25,'25 evidence version IDs')
    return m,marking,license_text

def source_checks(c,m):
    need(scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==51,'51 source CTI tables')
    need(c.execute("SELECT id,name,is_active FROM cti.organizations ORDER BY id").fetchall()==[(1,'els',True)],'only els owner')
    need(c.execute("SELECT id,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id").fetchall()==[(1,1,False,False)],'disabled owned source, no redistribution')
    for t in ('users','v2_db_actor_bindings','v2_org_user_roles','v2_common_intel_approvals','user_roles','v2_authority_custodians','v2_operator_authorizations'):
        need(scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==28,'28 existing versions')
    ids=[r[0] for r in c.execute("SELECT version_id FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND redistribution_allowed=false ORDER BY version_id")]
    need(ids==sorted(m['version_ids']),'25 exact private evidence versions')
    need(c.execute('SELECT content_hash FROM cti.raw_documents WHERE source_id=1').fetchall()==[(m['original_document_sha256'],)],'raw document evidence hash')
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)')==3,'three original orphan versions')
    return ids

def table_columns(c):
    rows=c.execute("""SELECT t.table_name,c.column_name FROM information_schema.tables t
        JOIN information_schema.columns c USING(table_schema,table_name)
        WHERE t.table_schema='cti' AND t.table_type='BASE TABLE' ORDER BY t.table_name,c.ordinal_position""").fetchall()
    out={}
    for t,col in rows: out.setdefault(t,[]).append(col)
    return out

def fixture(c,org,role):
    name='cti_306b_'+uuid.uuid4().hex
    uid=scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,name+'@example.invalid','test:'+name))
    c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
    c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(name)))
    c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(name)))
    c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(name,uid))
    if role: assign(c,uid,org,role)
    return uid,name

def as_role(c,role=None):
    c.execute('RESET SESSION AUTHORIZATION')
    if role: c.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))

def check_reader(c,ids,expected,label):
    p=[scalar(c,'SELECT cti.v2_can_read_version(%s)',(v,)) for v in ids]
    r=scalar(c,'SELECT count(*) FROM cti.stix_object_versions WHERE version_id=ANY(%s)',(ids,))
    l=scalar(c,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=ANY(%s)',(ids,))
    need(p==[expected]*len(ids) and r==l==(len(ids) if expected else 0),label+' / predicate + RLS + list')

def exercise(c,ids,m,marking,license_text):
    with c.transaction(force_rollback=True):
        c.execute('UPDATE cti.organizations SET v2_platform_owner=true WHERE id=1')
        org=scalar(c,"INSERT INTO cti.organizations(name) VALUES('Synthetic customer rehearsal') RETURNING id")
        uid,publisher=fixture(c,1,'CTI v2 Org Administrator')
        _,viewer=fixture(c,org,'CTI v2 Viewer')
        _,no_rbac=fixture(c,org,None)
        as_role(c,viewer); check_reader(c,ids,False,'all 25 private before approval')
        as_role(c)
        review_id=uuid.uuid4(); now=datetime.now(timezone.utc)
        c.execute('''INSERT INTO cti.v2_common_source_reviews(review_id,source_id,owner_id,source_name,source_type,source_url,license_label,license_url,license_text,license_sha256,reviewed_markings,reviewed_by,reviewed_at,valid_until)
            SELECT %s,id,owner_organization_id,name,source_type,base_url,license_info,%s,%s,%s,%s,%s,%s,%s FROM cti.data_sources WHERE id=1''',
            (review_id,LICENSE_URL,license_text,m['sha256']['LICENSE.txt'],Jsonb({REF:marking}),uid,now-timedelta(seconds=2),now+timedelta(hours=1)))
        print('SYNTHETIC REVIEW ONLY - not a real license approval',flush=True)
        need(all(scalar(c,'SELECT cti.v2_platform_common_review(%s)',(v,))==review_id for v in ids),'all 25 actual records pass source/marking/provenance evaluation')
        need(all(scalar(c,'SELECT cti.stix_cross_org_marking_safe(%s)',(v,)) is False for v in ids),'original cross-org marking rule unchanged')
        as_role(c,viewer); check_reader(c,ids,False,'review alone does not publish')
        as_role(c,publisher)
        for v in ids:
            c.execute('SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)',(v,'Isolated evidence rehearsal','Synthetic review '+str(review_id),'Original MITRE statement',uuid.uuid4()))
        as_role(c)
        need(scalar(c,"SELECT count(*) FROM cti.v2_common_intel_approvals WHERE status='approved' AND source_review_id=%s",(review_id,))==25,'25 rehearsal publications bound to review')
        need(scalar(c,"SELECT count(*) FROM cti.object_access_policies WHERE version_id=ANY(%s) AND visibility='public' AND redistribution_allowed=false",(ids,))==25,'25 common / no external flag')
        as_role(c,viewer); check_reader(c,ids,True,'authorized viewer all 25 common')
        need(scalar(c,'SELECT count(*) FROM cti.raw_documents')==0,'customer raw documents hidden')
        as_role(c,no_rbac); check_reader(c,ids,False,'no RBAC denies all 25')
        as_role(c); c.execute("UPDATE cti.v2_common_source_reviews SET revoked_at=clock_timestamp(),revoke_reason='Synthetic revocation' WHERE review_id=%s",(review_id,))
        as_role(c,viewer); check_reader(c,ids,False,'revocation denies all 25')
        as_role(c)
    need(scalar(c,'SELECT count(*) FROM cti.users')==0 and scalar(c,'SELECT count(*) FROM cti.v2_common_source_reviews')==0 and scalar(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'synthetic identities and approvals rolled back')

def main():
    print('CTI 30.6B | REAL DATA ISOLATED REHEARSAL | NO LIVE WRITES',flush=True)
    m,marking,license_text=evidence()
    candidate=BASE/'30_6_common_license_TEST.sql'
    need(file_hash(candidate)==(BASE/'candidate.sha256').read_text().strip(),'exact 30.6 candidate SQL')
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    if user!='postgres': raise RuntimeError('postgres required')
    password=getpass.getpass('PostgreSQL sifresi: ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    backup=BASE.parent.parent/('CTI_30_6B_Prova_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S'))
    backup.mkdir(exist_ok=False); dump=backup/'cti_platformu_vt_before_30_6.backup'
    report={'status':'incomplete','candidate_sha256':file_hash(candidate)}
    temp=Path(tempfile.mkdtemp(prefix='cti306b_')); data=temp/'cluster'; pwfile=temp/'pw.txt'
    started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user=user,password=password,connect_timeout=8,options='-c default_transaction_read_only=on') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            need(c.execute("SELECT current_database(),current_user,session_user,current_setting('port'),current_setting('transaction_read_only')").fetchone()==(SOURCE,'postgres','postgres','5432','on'),'live identity / read only')
            need(scalar(c,"SELECT current_setting('server_version_num')::int")//10000==18,'source PG18')
            sid=scalar(c,'SELECT system_identifier FROM pg_control_system()')
            ids=source_checks(c,m); cols=table_columns(c); need(len(cols)==51,'51 table columns captured')
            roles=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
            names=[r[0] for r in roles]
            need(set(h.ROLES)<=set(names) and not any(any(r[2:]) for r in roles),'all CTI roles NOLOGIN and non-elevated')
            need(scalar(c,"SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND (rolconfig IS NOT NULL OR rolconnlimit<>-1 OR rolvaliduntil IS NOT NULL)",(names,))==0,'no custom CTI role settings')
            memberships=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
            need(all(a in names and b in names for a,b,*_ in memberships),'no external role memberships')
            before=data_fingerprints(c,cols); seq=sequences(c); inv=inventory(c)
            snap=scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U',user,'-d',SOURCE,'--no-password','--format=custom','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'full backup saved'); report['backup_sha256']=file_hash(dump)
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
            restored=inventory(c); need(all(restored.get(k)==v for k,v in inv.items() if k!='veritabani'),'restored inventory matches')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'all old rows and sequences restored')
            source_checks(c,m)
            with c.transaction():
                c.execute(candidate.read_text(encoding='utf-8'))
                need(scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==52,'52 isolated tables')
                need(data_fingerprints(c,cols)==before,'all original 51 table rows preserved')
            exercise(c,ids,m,marking,license_text)
            need(data_fingerprints(c,cols)==before,'all original 51 table rows unchanged after rehearsal rollback')
        report['status']='isolated_actual_data_rehearsal_passed'
        print('30.6B PASSED: 25 actual versions / simulated review and publication / revocation / no live writes',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: preserve isolated folder',temp,flush=True)
        if cleanup: shutil.rmtree(temp)
        report['isolated_cleanup']=cleanup
        (backup/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        print('DURUM:',report['status'],'| backup:',backup,flush=True)
        print('LIMIT: simulated review, no production identity, no publication or migration on source 5432.',flush=True)
    return 0 if cleanup and report['status']=='isolated_actual_data_rehearsal_passed' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,(RuntimeError,AssertionError)) and not str(e).startswith(('pg_dump','pg_restore','pg_ctl','initdb')) else 'See last check',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
