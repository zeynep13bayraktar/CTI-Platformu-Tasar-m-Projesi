"""T161 post-migration read-only account/runtime preparation; no role or account writes."""
import getpass, json, os, secrets, warnings
from pathlib import Path
import cti14_main_cutover as cut
import cti14_mitre_install as mitre
from cti14_restore_rehearsal import require,digest
from cti14_relation_diagnostic import RUN_ID
from cti_main_runtime_candidate import MainRuntimeCandidate,valid_role,PATHS


def check_state(state,record):
    require(record['run_id']==RUN_ID and record['scope']=='main SQL migration only; no real account or MITRE approval','Wrong T160 marker')
    snap,_,extra=state
    require(snap==record['main_snapshot'] and digest(extra)==record['extra_acl_digest'],'Current main differs from T160 acceptance')
    require(len(snap['data'])==59 and snap['data']['users'][0]==snap['data']['v2_db_actor_bindings'][0]==0,'Unexpected table/user inventory')


def selector(items,role,parents,kind):
    # pg_hba file rules are a planning inventory, not proof of the loaded first match.
    if items is None: return 'unknown'
    if 'all' in items: return 'all'
    if kind=='db':
        if 'cti_platformu_vt' in items:return 'exact'
        if any(x in ('sameuser','samerole','samegroup') or x.startswith(('/','@')) for x in items):return 'review'
    else:
        if role in items:return 'exact'
        if any(x.startswith('+') and x[1:] in parents for x in items):return 'membership'
        if any(x.startswith(('/','@')) for x in items):return 'review'
    return 'other'


def hba_inventory(c,role):
    parents={r[0] for r in c.execute("SELECT rolname FROM pg_roles WHERE pg_has_role('cti_tenant_reader',oid,'MEMBER')").fetchall()}
    parents.add('cti_tenant_reader')
    rows=c.execute('SELECT rule_number,type,database,user_name,address,netmask,auth_method,error FROM pg_hba_file_rules ORDER BY rule_number NULLS LAST').fetchall()
    require(rows and all(r[7] is None for r in rows),'HBA file has parse errors')
    report=[]
    for number,typ,db,users,addr,mask,method,_ in rows:
        if typ=='local':continue
        ds=selector(db,role,parents,'db'); us=selector(users,role,parents,'user')
        if ds=='other' or us=='other':continue
        if addr in ('127.0.0.1','::1') and mask in ('255.255.255.255','ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',None): scope='loopback-exact'
        elif addr in ('all','samehost','samenet','0.0.0.0','::'):scope='broad-or-host'
        else:scope='review-address'
        report.append({'rule':number,'type':typ,'database_selector':ds,'role_selector':us,'address_scope':scope,'method':method})
    return report,digest(rows)


def collect(c,record,role):
    cut.guard(c,record['main_identity'],True); mitre.setup(c); cut.check_dynamic(c)
    state=mitre.capture(c); check_state(state,record)
    require(c.execute('SELECT NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)',(role,)).fetchone()==(True,),'Planned role already exists')
    require(c.execute('SELECT id FROM cti.organizations WHERE is_active ORDER BY id').fetchall()==[(1,)],'Expected single active organization')
    base=c.execute("SELECT name FROM cti.roles WHERE name IN ('CTI v2 Analyst','CTI v2 Viewer') ORDER BY name").fetchall()
    require(base==[('CTI v2 Analyst',),('CTI v2 Viewer',)],'Missing baseline application roles')
    rules,hash_=hba_inventory(c,role)
    others=c.execute("SELECT count(*) FROM pg_database WHERE datname<>current_database() AND datallowconn AND has_database_privilege('cti_tenant_reader',oid,'CONNECT')").fetchone()[0]
    return state, rules, hash_,others


def main():
    from api.db import dpapi,plain_path
    import psycopg
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment')
    base=plain_path(Path(os.environ['LOCALAPPDATA']),True)
    root=base/'ELS_CTI_stage14_rehearsal'/RUN_ID; out=root/'main_cutover_t159'
    for p in (root.parent,root,out):plain_path(p,True)
    require(not (root/'cluster'/'postmaster.pid').exists(),'Stop rehearsal first')
    marker=plain_path(out/'main_migration_accepted.json',False)
    record=json.loads(marker.read_text(encoding='utf-8'))
    done=out/'main_runtime_prepare.json'; require(not done.exists(),'Previous runtime preparation exists; inspect before retry')
    require(not (base/'ELS_CTI_main_app_v1').exists(),'Unexpected permanent credential directory')
    require(input('Type PREPARE-RUNTIME-14 (read only): ').strip()=='PREPARE-RUNTIME-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning); pw=getpass.getpass('MAIN postgres password (read only): ')
    role='cti_api_app_'+secrets.token_hex(8); require(valid_role(role),'Invalid planned role')
    with cut.connect(pw,True) as c: before=collect(c,record,role)
    print('T161A PASS - exact T160 main state; no users/bindings; inactive MITRE',flush=True)
    require(psycopg.pq.version()>=160000,'libpq too old for require_auth')
    psycopg.conninfo.make_conninfo(require_auth='scram-sha-256')
    sample=secrets.token_bytes(48); blob=dpapi(sample,True)
    require(sample not in blob and dpapi(blob,False)==sample,'DPAPI roundtrip failed')
    app=MainRuntimeCandidate(record['main_identity']['database_oid'],lambda: []).app()
    require(set(app.openapi()['paths'])==PATHS,'Unexpected routes')
    print('T161B PASS - libpq require_auth parameter, DPAPI sample roundtrip, 17 candidate routes; no credentials',flush=True)
    print('T161C HBA planning inventory (not effective authentication proof):',flush=True)
    for rule in before[1]:print(json.dumps(rule,sort_keys=True),flush=True)
    print('Candidate HBA rows:',len(before[1]),'; other connectable DBs for tenant_reader:',before[3],flush=True)
    with cut.connect(pw,True) as c: after=collect(c,record,role)
    require(before==after,'Checked main state or HBA changed')
    print('T161D PASS - checked main state and HBA file inventory unchanged',flush=True)
    cut.write_new(done,{'run_id':RUN_ID,'main_identity':record['main_identity'],'main_snapshot':record['main_snapshot'],'extra_acl_digest':record['extra_acl_digest'],'planned_role':role,'hba_digest':before[2],'hba_inventory':before[1],'other_connectable_dbs':before[3],'scope':'read-only planning; no actor, no persistent vault or effective authentication proof'})
    print('STAGE 14 MAIN RUNTIME PREPARED - NO ACCOUNT OR HBA CHANGE; ENROLLMENT PENDING',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not delete records or rerun migration. Send only redacted terminal output.')
        raise SystemExit(1) from None
