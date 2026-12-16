"""T159: read-only main cutover gate and fresh logical backup. No migration."""
from __future__ import annotations
import getpass, hashlib, json, os, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run, binary, digest, check_bootstrap, connect_args
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID

ROOT=Path(__file__).resolve().parent
FILES={
 '01_app_read_foundation_rehearsal.sql':'58f88d430d7ccb0a36671b235d6d8aab8b246414260d4a9bb889d1acd122a362',
 '01_pipeline_candidate_clone.sql':'f0f8ea36d2ebad4f2039e752313dd1d5821f4704e569a35b858ce8c723e4a93d',
 '02_mitre_evidence_policy_clone.sql':'2163841044b84e6534843dcef234c3fc1e3f629d17f0e43b50eb2ad5ad316255',
 '03_mitre_local_read_candidate_clone.sql':'0314df988bd3e887e17f8075f51af4c201bfbc2c1db05a0e35b5099d7f40e64c',
}
MARKERS=('verified_acl_recheck.json','app_foundation_rehearsal.json','pipeline_install_rehearsal.json','mitre_install_rehearsal.json','http_actor_proof.json')
NEW_TABLES={'v2_mitre_local_read_app','v2_mitre_review_gate_app','v2_mitre_review_events_app'}

def file_sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def check_files(root):
    for name,expected in FILES.items():
        p=root/name
        require(p.is_file(),'Missing previously tested SQL: '+name)
        # T152 stored byte hash; T154/T156 stored UTF-8 normalized text hashes.
        actual=file_sha(p) if name==next(iter(FILES)) else hashlib.sha256(p.read_text(encoding='utf-8').encode('utf-8')).hexdigest()
        require(actual==expected,'SQL differs from proven version: '+name)
    return dict(FILES)

def check_markers(records,source,cluster):
    acl,foundation,pipeline,mitre,http=[records[x] for x in MARKERS]
    snap=source[0]
    for name,r in records.items():
        require(r.get('run_id')==RUN_ID and r.get('source_snapshot')==snap,'Main baseline differs from '+name)
    require(acl.get('source_db')==DB and acl.get('source_port')==SOURCE_PORT and acl.get('rehearsal_port')==REHEARSAL_PORT and Path(acl['cluster']).resolve()==cluster.resolve(),'Wrong original restore marker')
    require(acl.get('source_extra_acl_hashes')==source[3] and acl.get('source_extended_acl_hash')==digest(source[2]),'Main ACL state changed')
    require(foundation.get('sql_sha256')==FILES[next(iter(FILES))] and pipeline.get('candidate_sha256')==FILES['01_pipeline_candidate_clone.sql'],'Wrong foundation/pipeline SQL acceptance hashes')
    require(mitre.get('candidate_sha256')=={k:v for k,v in FILES.items() if k.startswith(('02_','03_'))},'Wrong MITRE SQL acceptance hashes')
    require(http.get('scope')=='ASGI HTTP/SCRAM/DPAPI in memory; no real account enrollment','Unexpected HTTP acceptance scope')
    end=mitre['rehearsal_snapshot']; require(http['rehearsal_snapshot']==end,'T158 differs from T157 accepted baseline')
    old=snap['data']; new=end['data']
    require(len(old)==56 and not (set(old)&NEW_TABLES) and set(new)==set(old)|NEW_TABLES,'Unexpected table inventory')
    require(all(old[k]==new[k] for k in old if k not in ('roles','permissions','role_permissions')),'Existing rehearsal data differs outside allowed IAM catalog')
    require(all(old[k][0]==a and new[k][0]==b for k,a,b in (('roles',8,10),('permissions',19,20),('role_permissions',16,18),('users',0,0),('v2_db_actor_bindings',0,0))),'Unexpected IAM row counts')
    require(new['v2_mitre_local_read_app'][0]==31795 and new['v2_mitre_review_gate_app'][0]==1 and new['v2_mitre_review_events_app'][0]==1,'Unexpected inactive MITRE table counts')
    require(snap['memberships']==end['memberships'],'Existing PostgreSQL role memberships differ')
    return end

def identity(password,cluster):
    import psycopg
    with psycopg.connect(host=HOST,hostaddr=HOST,port=SOURCE_PORT,dbname=DB,user='postgres',password=password,connect_timeout=10,options=r'-c default_transaction_read_only=on -c default_transaction_isolation=repeatable\ read -c statement_timeout=30000 -c lock_timeout=5000') as c:
        row=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_read_only'),current_setting('transaction_isolation'),current_setting('server_version_num')::int").fetchone()
        require(row[:4]==(DB,str(SOURCE_PORT),'postgres','postgres') and row[4] in (HOST,HOST+'/32') and row[6:8]==('on','repeatable read') and 180000<=row[8]<190000,'Wrong main read-only identity')
        require(Path(row[5]).resolve()!=cluster.resolve(),'Main points to rehearsal')
        check_bootstrap(c)
        require(not c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND backend_type='client backend')").fetchone()[0],'Close all other main-cluster clients before backup')
        require(c.execute("SELECT NOT EXISTS(SELECT 1 FROM pg_hba_file_rules WHERE error IS NOT NULL)").fetchone()==(True,),'Main pg_hba file has parse errors')
        sid=c.execute('SELECT system_identifier::text FROM pg_control_system()').fetchone()[0]
        oid=c.execute('SELECT oid FROM pg_database WHERE datname=current_database()').fetchone()[0]
        return {'system_identifier':sid,'database_oid':oid,'data_directory':str(Path(row[5]).resolve()),'server_version_num':row[8]}

def check_unchanged(before,after,first,last):
    require(before==after,'Checked main state changed; backup not accepted')
    require(first==last,'Main server identity changed')

def backup(pw,out):
    dump=out/'main_before_cutover.dump'; roles=out/'roles_without_passwords.sql'; toc=out/'archive_catalog.txt'
    run('pg_dump',[*connect_args(SOURCE_PORT,'postgres',DB),'-Fc','--create','-f',dump],pw)
    run('pg_dumpall',['-h',HOST,'-p',str(SOURCE_PORT),'-U','postgres','-l','postgres','-w','--roles-only','--no-role-passwords','-f',roles],pw)
    require(dump.is_file() and roles.is_file() and dump.stat().st_size>0 and roles.stat().st_size>0,'Missing backup or role definitions')
    # Offline SQL rendering checks archive readability; no -d/DB connection and no restore.
    run('pg_restore',['-l','-f',toc,dump])
    run('pg_restore',['-f',os.devnull,dump])
    require(toc.is_file() and toc.stat().st_size>0,'Missing archive catalog')
    return {p.name:{'sha256':file_sha(p),'bytes':p.stat().st_size} for p in (dump,roles,toc)}

def main():
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG* environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; out=root/'main_cutover_t159'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and out.resolve().parent==root.resolve(),'Wrong retained path')
    require((cluster/'PG_VERSION').read_text().strip()=='18' and not (cluster/'postmaster.pid').exists(),'Retained rehearsal must be stopped')
    require(not out.exists(),'Prior T159 directory exists; inspect before retry')
    for name in ('pg_dump','pg_dumpall','pg_restore'): binary(name)
    hashes=check_files(ROOT)
    records={name:json.loads((root/name).read_text(encoding='utf-8')) for name in MARKERS}
    require(input('Type PREPARE-MAIN-14 (backup only, no migration): ').strip()=='PREPARE-MAIN-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    pw=getpass.getpass('MAIN postgres password (read only): ')
    first=identity(pw,cluster); source=collect(SOURCE_PORT,pw,cluster); expected=check_markers(records,source,cluster)
    print('T159A PASS - exact main baseline, T149/T152/T155/T157/T158 acceptance chain and four SQL hashes',flush=True)
    out.mkdir(exist_ok=False)
    artifacts=backup(pw,out)
    print('T159B PASS - fresh logical backup, password-free role definitions, offline archive read and SHA-256',flush=True)
    after=collect(SOURCE_PORT,pw,cluster); last=identity(pw,cluster)
    check_unchanged(source,after,first,last)
    require(check_files(ROOT)==hashes,'SQL changed during preparation')
    print('T159C PASS - checked main state and server identity unchanged',flush=True)
    with (out/'cutover_ready.json').open('x',encoding='utf-8') as f:
        json.dump({'run_id':RUN_ID,'main_identity':first,'source_snapshot':source[0],'source_extra_acl_hashes':source[3],'source_extended_acl_hash':digest(source[2]),'expected_rehearsal_snapshot':expected,'sql_sha256':hashes,'backup_files':artifacts,'scope':'read-only preflight and logical backup only; no migration or real account/approval'},f,indent=2)
    print('T159D PASS - private cutover readiness record written',flush=True)
    print('STAGE 14 MAIN CUTOVER PREPARED - BACKUP VERIFIED READABLE; NO MIGRATION APPLIED',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('No migration attempted. Do not delete any DB or backup; do not share passwords or private records.')
        raise SystemExit(1) from None
