"""Install previously proven pipeline SQL on retained rehearsal only. Never main."""
from __future__ import annotations
import getpass, hashlib, json, os, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, QUERIES, require, run, digest
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID
from cti14_app_actor_proof import marker_check, connect, guard
from cti14_app_foundation import catalog, verify_target

ROOT=Path(__file__).resolve().parent
OWNER='cti_pipeline_read_owner_app'
PERM='pipeline.metadata.read'
ROLE='CTI v2 Pipeline Reader'
FN='pipeline_summary_app()'
PRIV='v2_privileged_expected(text)'
ACCESS='v2_auth_self_access_app()'
COLS={
 'data_sources':{'id','owner_organization_id'}, 'raw_documents':{'id','source_id'},
 'stix_ingestion_items':{'id','document_id','status','conflict_id'},
 'stix_version_conflicts':{'id','document_id','existing_version_id','status'},
 'object_access_policies':{'version_id','owner_organization_id'},
 'v2_ingest_service_events':{'stage','event','item_id','document_id'},
 'v2_ingest_work_leases':{'item_id','stage','expires_at'},
}
CANDIDATE_SHA='f0f8ea36d2ebad4f2039e752313dd1d5821f4704e569a35b858ce8c723e4a93d'

def migration(text):
    require(hashlib.sha256(text.encode('utf-8')).hexdigest()==CANDIDATE_SHA,'Candidate SQL differs from packaged proven version')
    old="current_database() !~ '^cti14pm_[0-9a-f]{16}$'"
    require(text.count(old)==1,'Unexpected candidate guard')
    return text.replace(old,"current_database() <> 'cti_platformu_vt'",1)

def add_acl(old,new,entry):
    require(entry not in old and sorted(new)==sorted([*old,entry]),'Unexpected ACL delta')

def check_catalog(before,after):
    for k in ('relations','constraints','indexes','views','triggers','sequence_definitions'):
        require(before[k]==after[k],'Unexpected catalog change: '+k)
    require(len(before['columns'])==len(after['columns']),'Column count changed')
    seen=set()
    for a,b in zip(before['columns'],after['columns']):
        require(a[:-1]==b[:-1],'Column definition changed')
        if a[2] in COLS.get(a[0],set()):
            add_acl(a[-1],b[-1],OWNER+'=r/postgres'); seen.add((a[0],a[2]))
        else: require(a==b,'Unexpected column ACL')
    require(seen=={(t,c) for t,cs in COLS.items() for c in cs},'Missing projected column')
    require(len(before['schema_acl'])==len(after['schema_acl'])==1,'Schema inventory changed')
    a,b=before['schema_acl'][0],after['schema_acl'][0]
    require(a[0]==b[0],'Schema owner changed'); add_acl(a[1],b[1],OWNER+'=U/postgres')
    old={r[0]:r for r in before['functions']}; new={r[0]:r for r in after['functions']}
    require(new.keys()==old.keys()|{FN},'Function inventory changed')
    for k,a in old.items():
        b=new[k]
        if k==ACCESS:
            require(a[:3]==b[:3],'Access function changed'); add_acl(a[3],b[3],OWNER+'=X/cti_security_function_owner')
        elif k==PRIV:
            needle="WHEN 'CTI v2 Pipeline Reader' THEN ARRAY['pipeline.metadata.read']"
            require(b[2].count(needle)==1,'Pipeline case missing')
            cleaned=b[2].replace("\n "+needle+" END"," END",1)
            require(cleaned==a[2] and a[:2]==b[:2] and a[3]==b[3],'Privileged function unexpected change')
        else: require(a==b,'Existing function changed: '+k)
    oldp={(r[0],r[1]):r for r in before['policies']}; newp={(r[0],r[1]):r for r in after['policies']}
    require(all(newp.get(k)==v for k,v in oldp.items()),'Existing policy changed')
    require(newp.keys()-oldp.keys()=={(t,'pipeline_metadata_select_app') for t in COLS},'Unexpected policy additions')
    for k in newp.keys()-oldp.keys(): require(newp[k][2:]==('PERMISSIVE',[OWNER],'SELECT','true',None),'Unexpected policy definition')

def data(c,exclude=False):
    from psycopg import sql
    names=[r[0] for r in c.execute("SELECT relname FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname='cti' AND relkind IN ('r','p') ORDER BY relname")]
    require(len(names)==56,'Table inventory changed')
    result={}
    for t in names:
        where=''
        if exclude:
            where={'roles':" WHERE name<>'CTI v2 Pipeline Reader'",'permissions':" WHERE code<>'pipeline.metadata.read'",'role_permissions':" WHERE role_id NOT IN (SELECT id FROM cti.roles WHERE name='CTI v2 Pipeline Reader')"}.get(t,'')
        q=sql.SQL("SELECT count(*),md5(coalesce(string_agg(h,'' ORDER BY h COLLATE \"C\"),'')) FROM (SELECT md5(to_jsonb(t)::text) h FROM {} t{} ) x").format(sql.Identifier('cti',t),sql.SQL(where))
        result[t]=list(c.execute(q).fetchone())
    return result

ROLE_QUERY="SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolvaliduntil::text,rolbypassrls,rolconfig FROM pg_roles ORDER BY rolname"
MEMBER_QUERY="SELECT r.rolname,u.rolname,g.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member JOIN pg_roles g ON g.oid=m.grantor ORDER BY 1,2,3,4,5,6"
def sequences(c):
    from psycopg import sql
    return {s:list(c.execute(sql.SQL('SELECT last_value,is_called FROM {}').format(sql.Identifier('cti',s))).fetchone()) for (s,) in c.execute("SELECT sequencename FROM pg_sequences WHERE schemaname='cti' ORDER BY sequencename")}

def install(c,cluster,accepted,script):
    verify_target(c,cluster)
    c.execute('SET LOCAL search_path=pg_catalog,cti,pg_temp'); c.execute("SET LOCAL timezone='UTC'"); c.execute("SET LOCAL DateStyle='ISO, YMD'"); c.execute("SET LOCAL bytea_output='hex'"); c.execute('SET LOCAL extra_float_digits=3'); c.execute('SET LOCAL row_security=on')
    before=catalog(c); old_data=data(c); old_seq=sequences(c); old_roles=c.execute(ROLE_QUERY).fetchall(); members=c.execute(MEMBER_QUERY).fetchall()
    require({'catalog':{k:digest(v) for k,v in before.items()},'data':old_data,'sequences':old_seq,'roles':digest(old_roles),'memberships':digest(members)}==accepted,'Transaction baseline differs')
    c.execute(script,prepare=False)
    after=catalog(c); check_catalog(before,after)
    require(data(c,True)==old_data,'Existing records changed')
    new_data=data(c)
    require(all(new_data[k][0]==old_data[k][0]+(1 if k in ('roles','permissions','role_permissions') else 0) for k in old_data),'Unexpected record count')
    require(c.execute("SELECT cti.v2_privileged_codes(id) FROM cti.roles WHERE name=%s",(ROLE,)).fetchall()==[([PERM],)],'Wrong privileged permission')
    require(c.execute("SELECT count(*) FROM cti.role_permissions rp JOIN cti.permissions p ON p.id=rp.permission_id WHERE p.code=%s",(PERM,)).fetchone()==(1,),'Permission linked elsewhere')
    roles=c.execute(ROLE_QUERY).fetchall(); added=[r for r in roles if r[0]==OWNER]
    require(len(added)==1 and [r for r in roles if r[0]!=OWNER]==old_roles,'Unexpected role change')
    require(not any(added[0][1:7]) and added[0][9] is False,'Unsafe owner attributes')
    require(c.execute(MEMBER_QUERY).fetchall()==members,'Role memberships changed')
    seq=sequences(c); require(seq.keys()==old_seq.keys() and all(seq[k]==v for k,v in old_seq.items() if k not in ('roles_id_seq','permissions_id_seq')),'Unexpected sequence change')
    require(c.execute("SELECT p.prosecdef,p.provolatile,p.proowner::regrole::text,p.proconfig FROM pg_proc p WHERE p.oid='cti.pipeline_summary_app()'::regprocedure").fetchone()==(True,'s',OWNER,['search_path=pg_catalog, cti, pg_temp','row_security=on']),'Unsafe function attributes')
    acl=c.execute("SELECT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END,a.privilege_type,a.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='cti.pipeline_summary_app()'::regprocedure").fetchall()
    require({r[0] for r in acl}=={OWNER,'cti_tenant_reader'} and all(r[1]=='EXECUTE' and (not r[2] or r[0]==OWNER) for r in acl),'Unsafe function ACL')
    require(c.execute('SELECT cti.pipeline_summary_app()').fetchone()==(None,),'Unbound postgres received summary')
    c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
    try: require(c.execute('SELECT cti.pipeline_summary_app()').fetchone()==(None,),'Unbound tenant received summary')
    finally: c.execute('RESET SESSION AUTHORIZATION')
    print('T155B PASS - exact candidate installed; seven SELECT policies; existing records, roles and marking functions preserved; unbound actors denied',flush=True)
    return {'catalog':{k:digest(v) for k,v in after.items()},'data':new_data,'sequences':seq,'roles':digest(roles),'memberships':digest(members)}

def main():
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'pipeline_mitre_candidate_proof.json'; done=root/'pipeline_install_rehearsal.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior installation or running cluster; inspect')
    script=migration((ROOT/'01_pipeline_candidate_clone.sql').read_text(encoding='utf-8'))
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type INSTALL-PIPE-14: ').strip()=='INSTALL-PIPE-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'pipeline_install_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect(REHEARSAL_PORT,pw,cluster); marker_check(record,source,before)
        print('T155A PASS - accepted pipeline candidate proof baseline revalidated',flush=True)
        with connect(pw,DB) as c:
            guard(c,cluster,DB); expected=install(c,cluster,before[0],script)
        print('T155C PASS - rehearsal transaction committed',flush=True)
        post=collect(REHEARSAL_PORT,pw,cluster); require(post[0]==expected,'Postcommit snapshot mismatch')
        print('T155D PASS - committed rehearsal snapshot rechecked',flush=True)
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during installation')
        print('T155E PASS - checked main unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':post[0],'candidate_sha256':CANDIDATE_SHA,'scope':'pipeline installation on rehearsal only; no MITRE read approval or user assignment'},f,indent=2)
    print('STAGE 14 PIPELINE APP REHEARSED - MAIN UNCHANGED; MITRE READ STILL DENIED',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__ + (' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly; transaction may have committed or advanced sequences. Never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None
