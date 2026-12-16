"""T160: explicit main SQL cutover; verified T159 backup, single transaction."""
from __future__ import annotations
import getpass, hashlib, json, os, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, require, digest, check_bootstrap
from cti14_acl_acceptance import collect, EXPECTED, SEQUENCES
from cti14_relation_diagnostic import RUN_ID
import cti14_cutover_preflight as pre
import cti14_app_foundation as foundation
import cti14_pipeline_install as pipeline
import cti14_mitre_install as mitre

ROOT=Path(__file__).resolve().parent
BACKUPS={'main_before_cutover.dump','roles_without_passwords.sql','archive_catalog.txt'}
DYNAMIC={'v2_mitre_review_gate_app','v2_mitre_review_events_app'}
SCOPE='read-only preflight and logical backup only; no migration or real account/approval'


def check_backup(out,record):
    files=record['backup_files']; require(set(files)==BACKUPS,'Wrong T159 backup inventory')
    for name in sorted(BACKUPS):
        p=out/name; r=files[name]
        require(p.is_file() and p.resolve().parent==out.resolve() and p.stat().st_size==r['bytes'] and r['bytes']>0 and pre.file_sha(p)==r['sha256'],'T159 backup changed: '+name)


def load_sql(root):
    pre.check_files(root)
    result=[]
    for i,(name,sha) in enumerate(pre.FILES.items()):
        raw=(root/name).read_bytes(); text=raw.decode('utf-8').replace('\r\n','\n')
        require(hashlib.sha256(raw if i==0 else text.encode()).hexdigest()==sha,'SQL changed while reading: '+name)
        def once(old,new):
            nonlocal text
            require(text.count(old)==1,'Unexpected SQL guard: '+name)
            text=text.replace(old,new,1)
        if i==0:
            once("current_setting('port') <> '55433'","current_setting('port') <> '5432'")
            once("OR replace(current_setting('data_directory'),chr(92),'/') NOT LIKE '%/ELS_CTI_stage14_rehearsal/80c8d1a405b4d64f/cluster'", "OR current_setting('data_directory') <> current_setting('cti.cutover_expected_directory')")
        else:
            once("current_database() !~ '^cti14pm_[0-9a-f]{16}$'" if i==1 else "current_database() !~ '^cti14mr_[0-9a-f]{16}$'", "current_database() <> 'cti_platformu_vt'")
            once("current_setting('port')<>'55433'", "current_setting('port')<>'5432'")
        result.append(text)
    return result


def verify_ready(record,source,identity,expected):
    require(record['run_id']==RUN_ID and record['scope']==SCOPE,'Wrong T159 readiness scope')
    require(record['main_identity']==identity and record['source_snapshot']==source[0],'Main changed since T159')
    require(record['source_extra_acl_hashes']==source[3] and record['source_extended_acl_hash']==digest(source[2]),'Main ACL changed since T159')
    require(record['sql_sha256']==pre.FILES and record['expected_rehearsal_snapshot']==expected,'T159 SQL or rehearsal acceptance mismatch')


def guard(c,expected,readonly=False):
    row=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_read_only'),current_setting('transaction_isolation'),current_setting('server_version_num')::int").fetchone()
    require(row[:4]==(DB,str(SOURCE_PORT),'postgres','postgres') and row[4] in (HOST,HOST+'/32') and row[6:8]==('on' if readonly else 'off','read committed'),'Wrong main transaction target')
    check_bootstrap(c)
    identity={'system_identifier':c.execute('SELECT system_identifier::text FROM pg_control_system()').fetchone()[0], 'database_oid':c.execute('SELECT oid FROM pg_database WHERE datname=current_database()').fetchone()[0], 'data_directory':str(Path(row[5]).resolve()), 'server_version_num':row[8]}
    require(identity==expected and 180000<=row[8]<190000,'Main identity changed')
    require(not c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND backend_type='client backend')").fetchone()[0],'Other main cluster clients present')
    return row[5]


def connect(pw,readonly=False):
    import psycopg
    return psycopg.connect(host=HOST,hostaddr=HOST,port=SOURCE_PORT,dbname=DB,user='postgres',password=pw,connect_timeout=10,options=r'-c default_transaction_isolation=read\ committed -c statement_timeout=600000 -c lock_timeout=5000 -c default_transaction_read_only='+('on' if readonly else 'off'))


def normalized_relation_hash(cat,extra,source_raw,source_acl):
    """Only the 16 exact known raw ACL differences may be normalized to rehearsal NULL."""
    old={r[0]:r for r in source_raw}; old_acl={r[0]:r for r in source_acl}
    acl={r[0]:r for r in extra['relation_acl']}; result=[]; seen=set()
    for r in cat['relations']:
        name=r[0]
        if name in old:
            require(r==old[name] and acl[name]==old_acl[name],'Existing relation or ACL changed: '+name)
        if name in EXPECTED:
            a=acl[name]; privilege=['postgres=rwU/postgres' if name in SEQUENCES else 'postgres=arwdDxtm/postgres']
            require(a[:3]==r[:3] and a[3] is False and a[4]==a[5]==r[5]==privilege and r[2]=='postgres' and r[1]==('S' if name in SEQUENCES else 'r'),'Not exact previously accepted owner-default ACL: '+name)
            result.append((*r[:5],[],r[6])); seen.add(name)
        else: result.append(r)
    require(seen==EXPECTED and set(old)<=set(acl),'Missing original relations')
    return digest(result)


def compare_rehearsal(state,source,expected,dynamic=False):
    snap,cat,extra=state
    comparable={**snap,'catalog':{**snap['catalog'],'relations':normalized_relation_hash(cat,extra,source[1],source[2])}}
    require(set(comparable)==set(expected),'Snapshot inventory differs')
    for k in ('catalog','sequences'):
        require(comparable[k]==expected[k], 'Accepted rehearsal differs: '+k+' '+','.join(sorted(n for n in set(comparable[k])|set(expected[k]) if comparable[k].get(n)!=expected[k].get(n))))
    require(comparable['roles']==expected['roles'] and comparable['memberships']==expected['memberships'],'Role or membership differs from accepted rehearsal')
    a,b=comparable['data'],expected['data']; require(a.keys()==b.keys(),'Table inventory differs from accepted rehearsal')
    exceptions=DYNAMIC if dynamic else set()
    require(all(a[k]==b[k] for k in a.keys()-exceptions),'Data differs from accepted rehearsal: '+','.join(sorted(k for k in a.keys()-exceptions if a[k]!=b[k])))
    if dynamic: require(all(a[k][0]==b[k][0]==1 for k in DYNAMIC),'MITRE gate/event counts differ')


def check_dynamic(c):
    mitre.check_inactive(c)
    # UUID/timestamp generated by this execution differ; every other field and temporal relation is checked.
    require(c.execute('''SELECT count(*) FROM cti.v2_mitre_review_gate_app g CROSS JOIN cti.v2_mitre_review_events_app e
      WHERE g.singleton AND NOT g.active AND NOT e.active AND e.db_session_user='postgres'
      AND g.invalidation_reason='candidate not approved' AND e.invalidation_reason=g.invalidation_reason
      AND g.reviewed_at=e.reviewed_at AND g.valid_until=e.valid_until AND g.invalidated_at=e.invalidated_at
      AND g.valid_until=g.reviewed_at+interval '1 hour' AND g.invalidated_at>=g.reviewed_at
      AND e.event_at>=g.invalidated_at AND e.event_id IS NOT NULL''').fetchone()==(1,),'MITRE inactive event differs')
    foundation.verify_denial(c)
    require(c.execute('SELECT cti.pipeline_summary_app() IS NULL').fetchone()==(True,),'Unbound pipeline access')
    c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
    try: require(c.execute('SELECT cti.pipeline_summary_app() IS NULL').fetchone()==(True,),'Unbound tenant pipeline access')
    finally: c.execute('RESET SESSION AUTHORIZATION')


def check_initial(state,source):
    snap,cat,extra=state
    require(snap==source[0] and cat['relations']==source[1] and extra['relation_acl']==source[2] and {k:digest(extra[k]) for k in pre_collect_extra()}==source[3],'Transaction baseline differs from T159')


def pre_collect_extra():
    from cti14_acl_acceptance import EXTRA
    return EXTRA


def write_new(path,value):
    with path.open('x',encoding='utf-8') as f:
        json.dump(value,f,indent=2,default=str); f.flush(); os.fsync(f.fileno())


def execute(c,scripts,source,records,identity,intent):
    from psycopg import sql
    directory=guard(c,identity); mitre.setup(c)
    # All existing CTI tables locked for the maintenance window; no server config changes.
    names=sorted(source[0]['data'])
    c.execute(sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT').format(sql.SQL(', ').join(sql.Identifier('cti',n) for n in names)))
    check_initial(mitre.capture(c),source)
    guard(c,identity)
    c.execute("SELECT set_config('cti.cutover_expected_directory',%s,true)",(directory,))
    write_new(intent,{'run_id':RUN_ID,'main_identity':identity,'source_snapshot':source[0],'scope':'main SQL transaction intent; not proof of commit'})
    before=mitre.capture(c)
    c.execute(scripts[0],prepare=False)
    after=mitre.capture(c); foundation.check_catalog(before[1],after[1]); foundation.verify_denial(c)
    compare_rehearsal(after,source,records['app_foundation_rehearsal.json']['rehearsal_snapshot'])
    print('T160B PASS - foundation matches accepted rehearsal',flush=True)
    before=after; c.execute(scripts[1],prepare=False)
    after=mitre.capture(c); pipeline.check_catalog(before[1],after[1])
    compare_rehearsal(after,source,records['pipeline_install_rehearsal.json']['rehearsal_snapshot'])
    print('T160C PASS - pipeline matches accepted rehearsal',flush=True)
    c.execute(scripts[2],prepare=False)
    mitre.check_evidence(c.execute('''SELECT (SELECT count(*) FROM pg_temp.pilot_source), (SELECT count(*) FROM pg_temp.pilot_docs), (SELECT count(*) FROM pg_temp.pilot_docs WHERE NOT valid), (SELECT count(*) FROM pg_temp.pilot_target), (SELECT count(*) FROM pg_temp.pilot_links), (SELECT count(*) FROM pg_temp.pilot_verified_links), (SELECT count(*) FROM pg_temp.pilot_eligible)''').fetchone())
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref=%s',(mitre.MARKING,)).fetchone()==(31795,),'Marking index mismatch')
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref<>%s',(mitre.MARKING,)).fetchone()==(0,),'Additional marking index entry')
    before=after; c.execute(scripts[3],prepare=False); c.execute('SET CONSTRAINTS ALL IMMEDIATE')
    check_dynamic(c)
    require(c.execute('SELECT count(*) FROM ((SELECT * FROM pg_temp.pilot_eligible EXCEPT SELECT * FROM '+mitre.MANIFEST+') UNION ALL (SELECT * FROM '+mitre.MANIFEST+' EXCEPT SELECT * FROM pg_temp.pilot_eligible)) d').fetchone()==(0,),'Manifest mismatch')
    after=mitre.capture(c); mitre.check_catalog(before[1],after[1],scripts[3]); mitre.check_extra(before[2],after[2]); compare_rehearsal(after,source,records['mitre_install_rehearsal.json']['rehearsal_snapshot'],True)
    # Original global default ACL untouched; existing roles/permissions rows match the rehearsal fingerprints.
    require(digest(after[2]['default_acl'])==source[3]['default_acl'],'Default ACL changed')
    guard(c,identity)
    print('T160D PASS - inactive MITRE, 59 tables, catalog, data, roles and sequences verified before commit',flush=True)
    return after


def main():
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; out=root/'main_cutover_t159'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and out.resolve().parent==root.resolve() and not (cluster/'postmaster.pid').exists(),'Wrong retained path or running rehearsal')
    intent=out/'main_migration_intent.json'; pending=out/'main_migration_precommit.json'; done=out/'main_migration_accepted.json'
    require(not any(p.exists() for p in (intent,pending,done)),'Previous main migration attempt exists; inspect, do not retry')
    record=json.loads((out/'cutover_ready.json').read_text(encoding='utf-8')); records={n:json.loads((root/n).read_text(encoding='utf-8')) for n in pre.MARKERS}
    scripts=load_sql(ROOT); check_backup(out,record)
    print('WRITES MAIN 127.0.0.1:5432/cti_platformu_vt; no real account or MITRE approval. Keep all other clients stopped.',flush=True)
    require(input('Type APPLY-MAIN-SQL-14 to migrate the MAIN database: ').strip()=='APPLY-MAIN-SQL-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning); pw=getpass.getpass('MAIN postgres password (migration): ')
    identity=pre.identity(pw,cluster); source=collect(SOURCE_PORT,pw,cluster); expected=pre.check_markers(records,source,cluster); verify_ready(record,source,identity,expected)
    require(load_sql(ROOT)==scripts,'SQL changed during verification'); check_backup(out,record)
    print('T160A PASS - T159 backup hashes, exact main identity and accepted baseline revalidated',flush=True)
    with connect(pw) as c:
        state=execute(c,scripts,source,records,identity,intent)
        write_new(pending,{'run_id':RUN_ID,'main_identity':identity,'snapshot':state[0],'extra_acl_digest':digest(state[2]),'scope':'precommit only; not proof of commit'})
        print('T160 COMMIT REQUEST - do not interrupt',flush=True)
    print('T160E PASS - main transaction committed',flush=True)
    with connect(pw,True) as c:
        guard(c,identity,True); mitre.setup(c); check_dynamic(c); post=mitre.capture(c)
        require(post==state,'Postcommit snapshot differs')
        compare_rehearsal(post,source,expected,True)
        guard(c,identity,True)
    print('T160F PASS - committed main snapshot and inactive policy rechecked',flush=True)
    write_new(done,{'run_id':RUN_ID,'main_identity':identity,'source_snapshot':source[0],'main_snapshot':post[0],'extra_acl_digest':digest(post[2]),'sql_sha256':pre.FILES,'scope':'main SQL migration only; no real account or MITRE approval'})
    print('STAGE 14 MAIN SQL MIGRATION VERIFIED - MITRE INACTIVE; REAL ACCOUNT AND RUNTIME ACCEPTANCE PENDING',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('STOP. Do not retry, restore, delete DB/roles or reset sequences. Commit status may be unknown; preserve private records and send redacted output.')
        raise SystemExit(1) from None
