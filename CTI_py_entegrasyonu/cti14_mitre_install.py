"""Install the tested T156 candidate INACTIVE on the retained 55433 rehearsal only."""
from __future__ import annotations
import getpass, json, os, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run, digest
from cti14_acl_acceptance import collect, ACL_QUERY, EXTRA
from cti14_relation_diagnostic import RUN_ID
from cti14_app_actor_proof import marker_check, connect
from cti14_app_foundation import catalog, verify_target
from cti14_pipeline_install import sequences, ROLE_QUERY, MEMBER_QUERY
from cti14_mitre_policy_proof import SQL_HASHES, verified_sql, check_evidence, TRIGGER_TABLES, GATE, MANIFEST, EVENTS, MARKING

ROOT=Path(__file__).resolve().parent
TABLES={x.split('.')[1] for x in (GATE,MANIFEST,EVENTS)}
NEW_RELATIONS=TABLES|{x+'_pkey' for x in TABLES}
NEW_FUNCTIONS={'v2_mitre_review_event_app()','v2_mitre_invalidate_app()'}
READ='v2_can_read_version(bigint)'
OWNER='cti_security_function_owner'
OLD_GUARD="current_database() !~ '^cti14mr_[0-9a-f]{16}$'"
NEW_GUARD="current_database() <> 'cti_platformu_vt'"
NEEDLE='IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN'
POLICIES={('v2_mitre_local_read_app','pilot_definer_read'),('v2_mitre_review_gate_app','mitre_gate_select_pilot'),('v2_mitre_review_gate_app','mitre_gate_invalidate_pilot'),('v2_mitre_review_events_app','mitre_events_insert_app')}

def migration(name,text):
    verified_sql(name,text)
    require(text.count(OLD_GUARD)==1,'Unexpected candidate guard')
    return text.replace(OLD_GUARD,NEW_GUARD,1)

def check_catalog(before,after,script):
    # All previously existing objects are compared exactly, except the one proven read branch.
    for k in ('relations','columns','constraints','indexes'):
        allowed=NEW_RELATIONS if k in ('relations','columns') else TABLES
        require([r for r in after[k] if r[0] not in allowed]==before[k],'Existing catalog changed: '+k)
    require({r[0] for r in after['relations']}-{r[0] for r in before['relations']}==NEW_RELATIONS,'Unexpected new relations')
    require({(r[0],r[1]) for r in after['indexes'] if r[0] in TABLES}=={(t,t+'_pkey') for t in TABLES},'Unexpected indexes')
    for k in ('views','sequence_definitions','schema_acl'):
        require(before[k]==after[k],'Unexpected catalog change: '+k)
    a={r[0]:r for r in before['functions']}; b={r[0]:r for r in after['functions']}
    require(b.keys()==a.keys()|NEW_FUNCTIONS,'Unexpected function inventory')
    require(script.count('$branch$')==2,'Unexpected patch text')
    branch=script.split('$branch$')[1]
    require(a[READ][2].count(NEEDLE)==1,'Unexpected original read branch')
    for k,v in a.items():
        expected=(*v[:2],v[2].replace(NEEDLE,branch,1),v[3]) if k==READ else v
        require(b[k]==expected,'Unexpected function change: '+k)
    p={(r[0],r[1]):r for r in before['policies']}; q={(r[0],r[1]):r for r in after['policies']}
    require(q.keys()==p.keys()|POLICIES and all(q[k]==v for k,v in p.items()),'Unexpected policy delta')
    for k in POLICIES:
        require(q[k][2:4]==('PERMISSIVE',[OWNER]),'Unexpected policy role')
        cmd='UPDATE' if k[1]=='mitre_gate_invalidate_pilot' else 'INSERT' if k[1]=='mitre_events_insert_app' else 'SELECT'
        require(q[k][4]==cmd,'Unexpected policy command')
    p={(r[0],r[1]):r for r in before['triggers']}; q={(r[0],r[1]):r for r in after['triggers']}
    additions={(t,'v2_mitre_invalidate_app') for t in TRIGGER_TABLES}|{('v2_mitre_review_gate_app','v2_mitre_review_event_app')}
    require(q.keys()==p.keys()|additions and all(q[k]==v for k,v in p.items()),'Unexpected trigger delta')
    require(all(q[k][2]=='A' for k in additions),'New trigger not ALWAYS')

def setup(c):
    for s in ("search_path=pg_catalog,cti,pg_temp","timezone='UTC'","DateStyle='ISO, YMD'","bytea_output='hex'","extra_float_digits=3","row_security=on","statement_timeout='10min'"):
        c.execute('SET LOCAL '+s)

def data(c):
    from psycopg import sql
    names=[r[0] for r in c.execute("SELECT relname FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace WHERE n.nspname='cti' AND relkind IN ('r','p') ORDER BY relname")]
    return {t:list(c.execute(sql.SQL("SELECT count(*),md5(coalesce(string_agg(h,'' ORDER BY h COLLATE \"C\"),'')) FROM (SELECT md5(to_jsonb(t)::text) h FROM {} t) x").format(sql.Identifier('cti',t))).fetchone()) for t in names}

def capture(c):
    cat=catalog(c); rows=data(c)
    snap={'catalog':{k:digest(v) for k,v in cat.items()},'data':rows,'sequences':sequences(c),'roles':digest(c.execute(ROLE_QUERY).fetchall()),'memberships':digest(c.execute(MEMBER_QUERY).fetchall())}
    extra={'relation_acl':c.execute(ACL_QUERY).fetchall(), **{k:c.execute(q).fetchall() for k,q in EXTRA.items()}}
    return snap,cat,extra

def check_extra(a,b):
    for k in ('relation_acl','column_acl_nulls','function_acl_nulls'):
        allowed=NEW_FUNCTIONS if k=='function_acl_nulls' else NEW_RELATIONS
        require([r for r in b[k] if r[0] not in allowed]==a[k],'Existing ACL representation changed: '+k)
    for k in ('schema_acl_nulls','default_acl'):
        require(a[k]==b[k],'Unexpected ACL change: '+k)

def check_inactive(c):
    require(c.execute('SELECT active,invalidated_at IS NOT NULL,invalidation_reason FROM '+GATE+' WHERE singleton').fetchall()==[(False,True,'candidate not approved')],'Gate must be inactive')
    require(c.execute('SELECT count(*) FROM '+MANIFEST).fetchone()==(31795,),'Wrong manifest count')
    require(c.execute('SELECT active,db_session_user,invalidation_reason FROM '+EVENTS).fetchall()==[(False,'postgres','candidate not approved')],'Unexpected event')
    require(c.execute("SELECT count(*) FROM pg_class WHERE oid IN (%s::regclass,%s::regclass,%s::regclass) AND relrowsecurity AND relforcerowsecurity AND relowner='postgres'::regrole",(GATE,MANIFEST,EVENTS)).fetchone()==(3,),'Unsafe new tables')
    triggers=c.execute("SELECT c.relname,t.tgenabled,t.tgtype FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE t.tgfoid='cti.v2_mitre_invalidate_app()'::regprocedure AND NOT t.tgisinternal").fetchall()
    require(len(triggers)==12 and set(triggers)=={(t,'A',62) for t in TRIGGER_TABLES},'Invalidation coverage mismatch')
    require(c.execute("SELECT t.tgenabled,t.tgtype FROM pg_trigger t WHERE t.tgrelid=%s::regclass AND t.tgfoid='cti.v2_mitre_review_event_app()'::regprocedure AND NOT t.tgisinternal",(GATE,)).fetchall()==[('A',21)],'Review event trigger mismatch')
    for table,privs in ((GATE,{'SELECT'}),(MANIFEST,{'SELECT'}),(EVENTS,{'INSERT'})):
        rows=c.execute("SELECT a.grantee::regrole::text,a.privilege_type,a.is_grantable,a.grantor::regrole::text FROM pg_class p CROSS JOIN LATERAL aclexplode(coalesce(p.relacl,acldefault('r',p.relowner))) a WHERE p.oid=%s::regclass AND a.grantee<>p.relowner",(table,)).fetchall()
        require(set(rows)=={(OWNER,p,False,'postgres') for p in privs},'Unexpected table ACL: '+table)
    cols=c.execute("SELECT c.relname,a.attname,x.grantee::regrole::text,x.privilege_type,x.is_grantable,x.grantor::regrole::text FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN LATERAL aclexplode(a.attacl) x WHERE c.oid IN (%s::regclass,%s::regclass,%s::regclass)",(GATE,MANIFEST,EVENTS)).fetchall()
    require(set(cols)=={('v2_mitre_review_gate_app',n,OWNER,'UPDATE',False,'postgres') for n in ('active','invalidated_at','invalidation_reason')},'Unexpected column ACL')
    for f in NEW_FUNCTIONS:
        attrs=c.execute('SELECT prosecdef,proowner::regrole::text,proconfig FROM pg_proc WHERE oid=%s::regprocedure',('cti.'+f,)).fetchone()
        require(attrs==(True,OWNER,['search_path=pg_catalog, cti, pg_temp']),'Unsafe trigger function')
        acl=c.execute("SELECT a.grantee::regrole::text,a.privilege_type FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid=%s::regprocedure",('cti.'+f,)).fetchall()
        require(acl==[(OWNER,'EXECUTE')],'Unsafe trigger function ACL')
    c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
    try:
        require(c.execute("SELECT cti.v2_actor_id() IS NULL AND NOT EXISTS(SELECT 1 FROM unnest(%s::text[]) n(t) WHERE has_table_privilege(session_user,n.t,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,n.t,'SELECT,INSERT,UPDATE'))",([GATE,MANIFEST,EVENTS],)).fetchone()==(True,),'Unbound tenant or direct ACL exposed')
    finally: c.execute('RESET SESSION AUTHORIZATION')

def install(c,cluster,accepted,evidence,script):
    verify_target(c,cluster); setup(c)
    before,cat,extra=capture(c); require(before==accepted,'Transaction baseline differs')
    c.execute(evidence,prepare=False)
    check_evidence(c.execute('''SELECT (SELECT count(*) FROM pg_temp.pilot_source), (SELECT count(*) FROM pg_temp.pilot_docs), (SELECT count(*) FROM pg_temp.pilot_docs WHERE NOT valid), (SELECT count(*) FROM pg_temp.pilot_target), (SELECT count(*) FROM pg_temp.pilot_links), (SELECT count(*) FROM pg_temp.pilot_verified_links), (SELECT count(*) FROM pg_temp.pilot_eligible)''').fetchone())
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref=%s',(MARKING,)).fetchone()==(31795,),'Marking index mismatch')
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref<>%s',(MARKING,)).fetchone()==(0,),'Additional marking index entry')
    c.execute(script,prepare=False)
    check_inactive(c)
    require(c.execute('SELECT count(*) FROM ((SELECT * FROM pg_temp.pilot_eligible EXCEPT SELECT * FROM '+MANIFEST+') UNION ALL (SELECT * FROM '+MANIFEST+' EXCEPT SELECT * FROM pg_temp.pilot_eligible)) d').fetchone()==(0,),'Manifest mismatch')
    after,newcat,newextra=capture(c); check_catalog(cat,newcat,script); check_extra(extra,newextra)
    require({k:v for k,v in after['data'].items() if k not in TABLES}==before['data'] and set(after['data'])==set(before['data'])|TABLES,'Existing data changed')
    require(all(after[k]==before[k] for k in ('sequences','roles','memberships')),'Existing sequences or role state changed')
    print('T157B PASS - exact candidate installed INACTIVE; evidence, ACL/RLS, old data and catalog verified',flush=True)
    return after,newcat,newextra

def main():
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'mitre_policy_candidate_proof.json'; done=root/'mitre_install_rehearsal.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior installation or running cluster; inspect')
    evidence,script=[migration(n,(ROOT/n).read_text(encoding='utf-8')) for n in SQL_HASHES]
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type INSTALL-MITRE-INACTIVE-14: ').strip()=='INSTALL-MITRE-INACTIVE-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'mitre_install_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect(REHEARSAL_PORT,pw,cluster); marker_check(record,source,before)
        print('T157A PASS - accepted MITRE candidate proof baseline revalidated',flush=True)
        with connect(pw,DB) as c:
            expected=install(c,cluster,before[0],evidence,script)
        print('T157C PASS - rehearsal transaction committed',flush=True)
        with connect(pw,DB) as c:
            c.execute('SET TRANSACTION READ ONLY');
            from cti14_restore_rehearsal import check_bootstrap
            g=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,current_setting('data_directory'),current_setting('transaction_read_only')").fetchone()
            require(g[:4]==(DB,str(REHEARSAL_PORT),'postgres','postgres') and g[4] in (HOST,HOST+'/32') and Path(g[5]).resolve()==cluster.resolve() and g[6]=='on','Wrong read-only recheck target'); check_bootstrap(c)
            setup(c); check_inactive(c); post=capture(c)
            require(post==expected,'Postcommit snapshot mismatch')
        print('T157D PASS - committed inactive rehearsal rechecked',flush=True)
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during installation')
        print('T157E PASS - checked main unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':post[0],'candidate_sha256':SQL_HASHES,'scope':'inactive MITRE rehearsal installation only; no real approval'},f,indent=2)
    print('STAGE 14 MITRE INACTIVE APP REHEARSED - MAIN UNCHANGED; NO READ APPROVAL',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly; inspect transaction/commit status. Never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None
