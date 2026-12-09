"""Local service login provisioning. Manual HBA change only, no CTI data writes."""
import getpass, hashlib, json, secrets, traceback, sys, warnings
from pathlib import Path
from datetime import datetime
import psycopg
from psycopg import sql
from cti_31_8_prova import S, SOURCE, schema, baseline, need
from cti_31_9_kurulum import roles, acl_extra, identity, quiet
from hba_rules import build_rules, LIVE_NAMES
BASE=Path(__file__).resolve().parent
HOST='127.0.0.1'; PORT=5432
ACCOUNTS=dict(zip(LIVE_NAMES,[('cti_ingest_service',1),('cti_stix_validator_service',3),('cti_v2_import_service',3)]))
PRIOR=BASE.parent/'CTI_32_3_Baglanti_Guvenligi_Provasi'/'reports'/'20261203_134616'/'report.json'

def hidden(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        return getpass.getpass(prompt)

def connect(db,user,password,**kw):
    return psycopg.connect(host=HOST,port=PORT,dbname=db,user=user,password=password,autocommit=True,connect_timeout=8,**kw)

def raw_hba(c,path): return bytes(S(c,'SELECT pg_read_binary_file(%s)',(path,)))
def hba_rows(c):
    rows=c.execute('SELECT type,database,user_name,address,netmask,auth_method,options,error FROM pg_hba_file_rules ORDER BY rule_number NULLS LAST').fetchall()
    need(bool(rows) and all(x[-1] is None for x in rows),'HBA parses')
    return rows

def normalize(raw): return raw.replace(b'\r\n',b'\n')
def check_hba(c,path,old,oldrows,prefix):
    need(S(c,'SHOW hba_file')==path,'HBA path unchanged')
    need(raw_hba(c,path)==prefix+old,'only tested HBA prefix added (original file preserved)')
    r=hba_rows(c)
    need(len(r)==len(oldrows)+3 and r[3:]==oldrows,'all original parsed HBA rules unchanged')
    expected=[('host',[SOURCE],LIVE_NAMES,'127.0.0.1','scram-sha-256'),('host',['replication'],LIVE_NAMES,'all','reject'),('host',['all'],LIVE_NAMES,'all','reject')]
    for row,e in zip(r[:3],expected):
        need((row[0],row[1],row[2],row[3],row[5])==e and not row[6],'exact leading HBA rule '+e[4])
    need(r[0][4]=='255.255.255.255','loopback /32 mask')

def no_direct(c,name,n):
    need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(name,))==n,'exact RPC count '+name)
    need(S(c,"WITH target_relations AS MATERIALIZED (SELECT r.oid FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p','m','f')) SELECT count(*) FROM target_relations r WHERE has_table_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,REFERENCES')",(name,name))==0,'no direct ACL '+name)
    need(S(c,"WITH target_sequences AS MATERIALIZED (SELECT r.oid FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind='S') SELECT count(*) FROM target_sequences r WHERE has_sequence_privilege(%s,r.oid,'USAGE,SELECT,UPDATE')",(name,))==0,'no direct sequence ACL '+name)

def role_state(c):
    r=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
    m=c.execute("SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE left(a.rolname,4)='cti_' OR left(b.rolname,4)='cti_' ORDER BY 1,2").fetchall()
    return r,m

def verify_roles(c,original):
    r,m=role_state(c)
    need(len(r)==29 and [x for x in r if x[0] not in ACCOUNTS]==original,'26 original roles preserved + three logins')
    need(all(x[1:]==(True,False,False,False,False,False,True) for x in r if x[0] in ACCOUNTS),'new logins non-elevated')
    need(m==sorted((role,name,False,True,False) for name,(role,n) in ACCOUNTS.items()),'only three INHERIT memberships, no SET or ADMIN')
    for name,(role,n) in ACCOUNTS.items():
        need(S(c,"SELECT rolpassword LIKE 'SCRAM-SHA-256$%%' AND rolconnlimit=2 AND a.rolvaliduntil IS NULL AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting s WHERE s.setrole=a.oid) FROM pg_catalog.pg_authid a WHERE a.rolname=%s",(name,)) is True,'SCRAM and connection limit '+name)
        no_direct(c,name,n)

def denied(c,q,label):
    try: c.execute(q)
    except psycopg.Error as e:
        need(e.sqlstate=='42501',label); return
    raise RuntimeError('unexpected allowed operation: '+label)

def refused(db,name,pw,expected,**kwargs):
    try:
        with connect(db,name,pw,**kwargs): raise RuntimeError('unexpected allowed connection: '+name+' / '+db)
    except psycopg.OperationalError as e:
        msg=str(e).lower()
        kinds=('pg_hba.conf rejects replication connection','pg_hba.conf rejects connection','password authentication failed')
        observed=next((k for k in kinds if k in msg),'unclassified')
        need(observed==expected,'authentication denial '+name+' / '+db+' / '+expected+' (observed '+observed+')')

def test_auth(c,passwords):
    dbs=[x[0] for x in c.execute('SELECT datname FROM pg_database WHERE datallowconn AND datname<>current_database() ORDER BY 1').fetchall()]
    need('postgres' in dbs,'other database present')
    for name,(role,n) in ACCOUNTS.items():
        with connect(SOURCE,name,passwords[name]) as w:
            need(w.execute("SELECT current_user,session_user,current_database(),current_setting('port')").fetchone()==(name,name,SOURCE,str(PORT)),'actual login '+name)
            denied(w,'SET ROLE postgres','no postgres escalation '+name)
            for r,_ in ACCOUNTS.values(): denied(w,sql.SQL('SET ROLE {}').format(sql.Identifier(r)),'no SET ROLE '+name+' / '+r)
            denied(w,'SELECT * FROM cti.stix_object_versions LIMIT 1','no direct read '+name)
        for db in dbs: refused(db,name,passwords[name],'pg_hba.conf rejects connection')
        refused(SOURCE,name,secrets.token_urlsafe(40),'password authentication failed')
        for other in ACCOUNTS:
            if other!=name: refused(SOURCE,name,passwords[other],'password authentication failed')
        refused(SOURCE,name,passwords[name],'pg_hba.conf rejects replication connection',replication='true')

def main():
    print('CTI 32.4 FIX2 | VERIFIED HBA RESUME | NO SOURCE ACTIVATION',flush=True)
    need(PRIOR.is_file(),'32.3 report exists'); p=json.loads(PRIOR.read_text(encoding='utf-8'))
    need(p.get('status')=='isolated_service_connection_boundary_verified' and p.get('cleanup') is True and p.get('live_writes') is False,'32.3 passed')
    prefix=build_rules(SOURCE,LIVE_NAMES).encode('ascii'); need((PRIOR.parent/'live_hba_candidate.txt').read_text(encoding='ascii')==prefix.decode('ascii'),'exact tested HBA candidate')
    pw=hidden('PostgreSQL sifresi (postgres): ')
    out=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); out.mkdir(parents=True,exist_ok=False)
    report={'status':'resume_preflight_incomplete','source_activation':False,'cti_data_writes':False}; created={}; sid=None; passwords={}
    try:
        with connect(SOURCE,'postgres',pw) as c:
            sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,PORT,sid); quiet(c); baseline(c)
            existing=c.execute('SELECT rolname,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=ANY(%s) ORDER BY rolname',(list(ACCOUNTS),)).fetchall()
            print('EXISTING SERVICE ACCOUNTS:',existing,flush=True)
            report['existing_service_accounts']=existing
            if existing:
                report['status']='existing_accounts_require_manual_review'
                raise RuntimeError('Service accounts already exist; no role changes made. Send output; do not rerun.')
            need(not existing,'all three service accounts absent after prior rollback')
            original,_=roles(c,26)
            need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 tables')
            for t in ('v2_ingest_work_leases','v2_ingest_service_events'): need(S(c,'SELECT count(*) FROM cti.'+t)==0,'empty '+t)
            need(S(c,'SHOW unix_socket_directories')=='','no Unix sockets (TCP-only tested boundary)')
            for role,n in ACCOUNTS.values(): no_direct(c,role,n)
            before=schema(c); acl=acl_extra(c); path=S(c,'SHOW hba_file')
            previous=BASE/'reports'/'20261203_140837'
            prev=json.loads((previous/'report.json').read_text(encoding='utf-8'))
            need(prev.get('status')=='manual_recovery_required' and prev.get('hba_path')==path,'prior recovery report and HBA path')
            old=(previous/'pg_hba.original.conf').read_bytes()
            candidate=(previous/'pg_hba.candidate.conf').read_bytes()
            need(hashlib.sha256(old).hexdigest()==prev['original_hba_sha256'],'original HBA backup hash')
            need(hashlib.sha256(candidate).hexdigest()==prev['candidate_hba_sha256'] and candidate==prefix+old,'exact previously tested HBA candidate')
            need(not old.startswith(b'\xef\xbb\xbf') and not any(name.encode() in old for name in ACCOUNTS),'original HBA has no service block')
            need(raw_hba(c,path)==candidate,'current HBA exactly matches verified candidate')
            rows=hba_rows(c); need(len(rows)>3,'original HBA rules present')
            oldrows=rows[3:]
            check_hba(c,path,old,oldrows,prefix)
            report.update(hba_path=path,original_hba_sha256=hashlib.sha256(old).hexdigest(),candidate_hba_sha256=hashlib.sha256(candidate).hexdigest(),previous_report=str(previous),status='hba_verified_no_accounts')
            print('HBA VERIFIED; no file changes required.',flush=True)
            with connect(SOURCE,'postgres',pw) as a: identity(a,SOURCE,PORT,sid)
            for name in ACCOUNTS:
                print('Parola yoneticisinde '+name+' icin ayri rastgele parola olustur ve sakla (en az 20 yazdirilabilir ASCII karakter).',flush=True)
                while True:
                    v=hidden(name+' parola: '); confirm=hidden(name+' tekrar: ')
                    if v!=confirm: print('Parolalar eslesmiyor. Tekrar gir.',flush=True); continue
                    if len(v)<20 or not all(33<=ord(x)<=126 for x in v): print('En az 20 ASCII karakter, bosluk yok. Tekrar gir.',flush=True); continue
                    if v==pw or v in passwords.values(): print('Diger parolalardan farkli olmali. Tekrar gir.',flush=True); continue
                    need(True,'distinct password confirmed '+name); passwords[name]=v; del v,confirm; break
            need(input('Uc gercek servis hesabi olusturmak icin ELS 32.4 KUR yaz: ').strip()=='ELS 32.4 KUR','explicit role creation approval')
            check_hba(c,path,old,oldrows,prefix); quiet(c); baseline(c); need(roles(c,26)[0]==original and schema(c)==before and acl_extra(c)==acl,'baseline unchanged before role creation')
            # Compute SCRAM verifier client-side, never send cleartext in DDL.
            with c.transaction():
                c.execute("SET LOCAL log_statement='none'"); c.execute("SET LOCAL log_min_error_statement='panic'")
                for name,(role,n) in ACCOUNTS.items():
                    verifier=c.pgconn.encrypt_password(passwords[name].encode('ascii'),name.encode('ascii'),b'scram-sha-256').decode('ascii')
                    need(verifier.startswith('SCRAM-SHA-256$'),'client-side SCRAM verifier '+name)
                    c.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2 PASSWORD {}').format(sql.Identifier(name),sql.Literal(verifier)))
                    c.execute(sql.SQL('GRANT {} TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(role),sql.Identifier(name)))
                    created[name]=S(c,'SELECT oid FROM pg_roles WHERE rolname=%s',(name,))
                verify_roles(c,original)
                after=schema(c); need(all(after[k]==before[k] for k in before if k not in ('roller','rol_uyelikleri')) and acl_extra(c)==acl,'CTI schema and direct ACL unchanged before commit')
            report['status']='accounts_committed_verification_pending'
            test_auth(c,passwords); check_hba(c,path,old,oldrows,prefix); verify_roles(c,original); baseline(c)
            after=schema(c); need(all(after[k]==before[k] for k in before if k not in ('roller','rol_uyelikleri')) and acl_extra(c)==acl,'CTI schema and direct ACL unchanged')
            with connect(SOURCE,'postgres',pw) as a: identity(a,SOURCE,PORT,sid)
            report['status']='local_32_4_service_logins_verified'; report['accounts']=list(ACCOUNTS)
    except BaseException:
        if created and sid is not None:
            try:
                with connect(SOURCE,'postgres',pw) as c,c.transaction():
                    identity(c,SOURCE,PORT,sid)
                    present=c.execute('SELECT rolname,oid,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=ANY(%s) ORDER BY rolname',(list(ACCOUNTS),)).fetchall()
                    need(all(created.get(name)==oid for name,oid,canlogin in present),'only exact roles created by this run present')
                    for name,oid,canlogin in present:
                        c.execute(sql.SQL('ALTER ROLE {} NOLOGIN').format(sql.Identifier(name)))
                with connect(SOURCE,'postgres',pw) as c:
                    identity(c,SOURCE,PORT,sid)
                    remaining=c.execute('SELECT rolname,oid,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=ANY(%s) ORDER BY rolname',(list(ACCOUNTS),)).fetchall()
                    need(all(created.get(name)==oid and not canlogin for name,oid,canlogin in remaining),'remaining created accounts verified NOLOGIN')
                report['remaining_accounts']=[(name,canlogin) for name,oid,canlogin in remaining]
                report['status']='failed_new_accounts_disabled' if remaining else 'failed_creation_rolled_back_no_accounts'
                print('RECOVERY:',report['status'],flush=True)
            except BaseException:
                report['status']='manual_recovery_required'; print('STOP: cannot verify account disable; preserve HBA restrictions; do not rerun.',flush=True)
        raise
    finally:
        passwords.clear(); (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8'); print('DURUM:',report['status'],'| REPORT:',out,flush=True)
        print('LIMIT: local TCP accounts only; manual HBA change; no worker activation, network collection, scheduler, publication, production vault or remote/TLS deployment.',flush=True)
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if type(e) is RuntimeError else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
