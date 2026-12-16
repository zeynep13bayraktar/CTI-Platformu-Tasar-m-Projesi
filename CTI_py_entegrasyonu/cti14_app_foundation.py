"""Install application read foundation on the verified retained rehearsal only."""
from __future__ import annotations
import getpass, json, os, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import (HOST, DB, SOURCE_PORT, REHEARSAL_PORT,
    BOOTSTRAP_ROLE, QUERIES, check_bootstrap, require, run, digest)
from cti14_acl_acceptance import collect, check_pair
from cti14_relation_diagnostic import RUN_ID

SQL_NAME='01_app_read_foundation_rehearsal.sql'
OWNERS={'cti_governance_read_owner_app','cti_iam_summary_owner_app','cti_audit_read_owner_app'}
FUNCS={'v2_auth_self_profile_app','v2_auth_self_access_app','sharing_governance_summary_app','iam_summary_app','audit_summary_app'}
POLICIES={'sharing_summary_read_app':5,'iam_summary_read_app':12,'audit_summary_read_app':1}


def same_json(a,b):
    return json.dumps(a,sort_keys=True,default=str)==json.dumps(b,sort_keys=True,default=str)


def verify_record(record, source, clone, cluster):
    require(record['source_db']==DB and record['source_port']==SOURCE_PORT and record['rehearsal_port']==REHEARSAL_PORT
        and record['run_id']==RUN_ID and Path(record['cluster']).resolve()==cluster.resolve(),'Wrong acceptance marker')
    for key,state in [('source',source),('rehearsal',clone)]:
        require(same_json(record[key+'_snapshot'],state[0]) and record[key+'_extra_acl_hashes']==state[3]
            and record[key+'_extended_acl_hash']==digest(state[2]), 'State changed since accepted restore: '+key)
    check_pair(source,clone)


def check_catalog(before,after):
    for key in ('relations','constraints','indexes','views','triggers','sequence_definitions'):
        require(before[key]==after[key], 'Unexpected catalog change: '+key)
    # Only new column SELECT ACLs to the three isolated owners are expected.
    def acl_without_new(items):
        return [x for x in items if x.split('=',1)[0] not in OWNERS]
    require(len(before['columns'])==len(after['columns']),'Column count changed')
    for a,b in zip(before['columns'],after['columns']):
        require(a[:-1]==b[:-1] and a[-1]==acl_without_new(b[-1]), 'Existing column changed')
        require(all(x.split('=',1)[0] in OWNERS and x.split('=',1)[1]=='r/postgres' for x in set(b[-1])-set(a[-1])), 'Unexpected column grant')
    require(len(before['schema_acl'])==len(after['schema_acl'])==1,'Schema count changed')
    a,b=before['schema_acl'][0],after['schema_acl'][0]
    require(a[0]==b[0] and a[1]==acl_without_new(b[1]),'Existing schema ACL changed')
    require(all(x.split('=',1)[0] in OWNERS and x.split('=',1)[1]=='U/postgres' for x in set(b[1])-set(a[1])), 'Unexpected schema grant')
    old={x[0]:x for x in before['functions']}; new={x[0]:x for x in after['functions']}
    require(old.keys()<=new.keys() and len(new)-len(old)==5,'Unexpected function inventory')
    require({x.split('(')[0].split('.')[-1] for x in new.keys()-old.keys()}==FUNCS,'Wrong new functions')
    for k,a in old.items():
        b=new[k]; name=k.split('(')[0].split('.')[-1]
        require(a[:2]==b[:2],'Function owner changed')
        if name=='v2_privileged_expected':
            require(a[3]==b[3] and b[2].replace("\n WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read'] END",' END')==a[2], 'Unexpected privileged function change')
        elif name=='v2_has_membership':
            require(a[2]==b[2] and a[3]==acl_without_new(b[3]),'Existing membership function changed')
            require(all(x.split('=',1)[0]=='cti_iam_summary_owner_app' and x.split('=',1)[1].startswith('X/') and '*' not in x for x in set(b[3])-set(a[3])), 'Unexpected membership grant')
        else:
            require(a==b,'Existing function changed: '+name)
    oldp={(r[0],r[1]):r for r in before['policies']}; newp={(r[0],r[1]):r for r in after['policies']}
    require(all(newp.get(k)==v for k,v in oldp.items()),'Existing policy changed')
    additions={k:newp[k] for k in newp.keys()-oldp.keys()}
    require(len(additions)==sum(POLICIES.values()),'Unexpected policy count')
    for name,count in POLICIES.items():
        require(sum(k[1]==name for k in additions)==count,'Unexpected policy inventory')
    for k,v in additions.items():
        require(v[2]=='PERMISSIVE' and len(v[3])==1 and v[3][0] in OWNERS and v[4]=='SELECT' and v[6] is None,'Unexpected policy scope')


def data_projection(c, exclude_audit_role=False):
    from psycopg import sql
    names=[r[0] for r in c.execute("SELECT relname FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname='cti' AND relkind IN ('r','p') ORDER BY relname")]
    require(len(names)==56,'Table inventory changed')
    result={}
    for name in names:
        where=sql.SQL('')
        if exclude_audit_role and name=='roles': where=sql.SQL(" WHERE name<>'CTI v2 Audit Reader'")
        if exclude_audit_role and name=='role_permissions': where=sql.SQL(" WHERE role_id NOT IN (SELECT id FROM cti.roles WHERE name='CTI v2 Audit Reader')")
        query=sql.SQL('SELECT count(*),md5(coalesce(string_agg(h,\'\' ORDER BY h COLLATE "C"),\'\')) FROM (SELECT md5(to_jsonb(t)::text) h FROM {} t{} ) x').format(sql.Identifier('cti',name),where)
        result[name]=list(c.execute(query).fetchone())
    return result


def verify_target(c,cluster):
    g=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_isolation'),current_setting('transaction_read_only'),current_setting('server_version_num')::int").fetchone()
    require(g[:4]==(DB,str(REHEARSAL_PORT),'postgres','postgres') and g[4] in (HOST,HOST+'/32') and Path(g[5]).resolve()==cluster.resolve() and g[6:8]==('read committed','off') and 180000<=g[8]<190000,'Wrong writable target')
    check_bootstrap(c)
    require(not c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend')").fetchone()[0],'Close other rehearsal clients')


def catalog(c): return {k:c.execute(q).fetchall() for k,q in QUERIES.items()}


def verify_denial(c):
    for identity in ('postgres','cti_tenant_reader'):
        if identity!='postgres': c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
        try:
            require(c.execute('SELECT cti.v2_actor_id() IS NULL AND NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_profile_app()) AND NOT EXISTS(SELECT 1 FROM cti.v2_auth_self_access_app()) AND cti.iam_summary_app() IS NULL AND cti.sharing_governance_summary_app() IS NULL AND cti.audit_summary_app() IS NULL').fetchone()[0], 'Unbound identity received data')
        finally:
            if identity!='postgres': c.execute('RESET SESSION AUTHORIZATION')


def install(cluster,password,sql_path):
    import psycopg
    from psycopg import sql
    with psycopg.connect(host=HOST,hostaddr=HOST,port=REHEARSAL_PORT,dbname=DB,user=BOOTSTRAP_ROLE,password=password,connect_timeout=10,options='-c default_transaction_read_only=off -c default_transaction_isolation=read\\ committed -c statement_timeout=180000 -c lock_timeout=5000') as c:
        verify_target(c,cluster)
        c.execute('SET LOCAL search_path=pg_catalog,cti,pg_temp'); c.execute("SET LOCAL timezone='UTC'"); c.execute("SET LOCAL DateStyle='ISO, YMD'"); c.execute("SET LOCAL bytea_output='hex'"); c.execute('SET LOCAL extra_float_digits=3'); c.execute('SET LOCAL row_security=on')
        before=catalog(c); data_before=data_projection(c)
        roles_before=c.execute('SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil,rolconfig FROM pg_roles ORDER BY rolname').fetchall()
        members_before=c.execute('SELECT * FROM pg_auth_members ORDER BY oid').fetchall()
        seqnames=[r[0] for r in c.execute("SELECT sequencename FROM pg_sequences WHERE schemaname='cti' ORDER BY sequencename")]
        def seq_values(): return {n:c.execute(sql.SQL('SELECT last_value,is_called FROM {}').format(sql.Identifier('cti',n))).fetchone() for n in seqnames}
        seq_before=seq_values()
        # SQL is generated from exact previously tested dev migrations, not from a live DB dump.
        c.execute(sql_path.read_text(encoding='utf-8'),prepare=False)
        after=catalog(c); check_catalog(before,after)
        require(data_projection(c,True)==data_before,'Existing table data changed')
        require(c.execute("SELECT count(*) FROM cti.roles WHERE name='CTI v2 Audit Reader'").fetchone()[0]==1 and c.execute('SELECT count(*) FROM cti.roles').fetchone()[0]==9 and c.execute('SELECT count(*) FROM cti.role_permissions').fetchone()[0]==17,'Unexpected role additions')
        require(c.execute("SELECT cti.v2_privileged_codes(id) FROM cti.roles WHERE name='CTI v2 Audit Reader'").fetchone()[0]==['audit.read'],'Wrong Audit Reader permission')
        roles_after=c.execute('SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil,rolconfig FROM pg_roles ORDER BY rolname').fetchall()
        require([r for r in roles_after if r[0] not in OWNERS]==roles_before and {r[0] for r in roles_after if r[0] in OWNERS}==OWNERS,'Existing roles changed')
        require(all(not any(r[1:8]) for r in roles_after if r[0] in OWNERS),'Unsafe owner role')
        require(c.execute('SELECT * FROM pg_auth_members ORDER BY oid').fetchall()==members_before,'Role memberships changed')
        seq_after=seq_values(); require(all(seq_after[k]==v for k,v in seq_before.items() if k!='roles_id_seq'),'Unexpected sequence change')
        # New functions must not be callable by PUBLIC or unrelated roles.
        for name in FUNCS:
            row=c.execute("SELECT p.prosecdef,p.provolatile,p.proowner::regrole::text,p.proconfig FROM pg_proc p WHERE p.oid=to_regprocedure(%s)",('cti.'+name+'()',)).fetchone()
            expected_owner={'iam_summary_app':'cti_iam_summary_owner_app','sharing_governance_summary_app':'cti_governance_read_owner_app','audit_summary_app':'cti_audit_read_owner_app'}.get(name,'cti_security_function_owner')
            require(row and row[:3]==(True,'s',expected_owner) and 'search_path=pg_catalog, cti, pg_temp' in row[3],'Unsafe new function')
            if name in ('iam_summary_app','sharing_governance_summary_app','audit_summary_app'): require('row_security=on' in row[3],'RLS setting missing')
            acl=c.execute("SELECT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END,a.privilege_type,a.is_grantable FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid=to_regprocedure(%s)",('cti.'+name+'()',)).fetchall()
            allowed={expected_owner,'cti_tenant_reader'} | (OWNERS if name=='v2_auth_self_access_app' else set())
            require({x[0] for x in acl}==allowed and all(x[1]=='EXECUTE' and (not x[2] or x[0]==expected_owner) for x in acl),'Unexpected new function ACL')
        verify_denial(c)
        print('T152B PASS - five app functions, three isolated owners, eighteen SELECT policies, existing records and membership preserved; unbound actors denied',flush=True)
        # Context manager commits only after all assertions above succeed.
    print('T152C PASS - rehearsal transaction committed',flush=True)


def main():
    require(os.name=='nt','Windows rehearsal only'); require(not any(k.upper().startswith('PG') for k in os.environ),'Unset PG* environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'verified_acl_recheck.json'; done=root/'app_foundation_rehearsal.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Verified retained cluster required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Previous migration or running cluster; inspect')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port 55433 occupied')
    require(input('Type REHEARSE-APP-14: ').strip()=='REHEARSE-APP-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    source_pw=getpass.getpass('MAIN postgres password (read only): '); clone_pw=getpass.getpass('SECOND rehearsal postgres password: ')
    record=json.loads(marker.read_text(encoding='utf-8')); source=collect(SOURCE_PORT,source_pw,cluster)
    started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'app_foundation_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        clone=collect(REHEARSAL_PORT,clone_pw,cluster); verify_record(record,source,clone,cluster)
        print('T152A PASS - exact accepted source and rehearsal snapshots revalidated',flush=True)
        install(cluster,clone_pw,Path(__file__).with_name(SQL_NAME))
        post=collect(REHEARSAL_PORT,clone_pw,cluster)
        require(post[0]['data']['roles'][0]==9 and post[0]['data']['role_permissions'][0]==17,'Postcommit role counts mismatch')
        require(all(post[0]['data'][k]==v for k,v in clone[0]['data'].items() if k not in ('roles','role_permissions')),'Postcommit data mismatch')
        print('T152D PASS - committed rehearsal rechecked',flush=True)
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,source_pw,cluster),'Main changed during rehearsal')
        print('T152E PASS - checked main state unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':post[0],'sql_sha256':__import__('hashlib').sha256(Path(__file__).with_name(SQL_NAME).read_bytes()).hexdigest(),'scope':'read foundation only; no users or live API acceptance'},f,indent=2)
    print('STAGE 14 APP READ FOUNDATION REHEARSED - MAIN UNCHANGED; AUTHORIZED ACTOR TESTS PENDING',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__ + (' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly: rehearsal may have committed or advanced a sequence; main not a migration target.')
        raise SystemExit(1) from None
