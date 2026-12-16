"""T166: isolated worker core + commit-visible MITRE invalidation. Never run live worker CLI."""
from contextlib import ExitStack
import getpass, hashlib, json, re, secrets, warnings, uuid
from pathlib import Path
from importlib.metadata import version

ROOT=Path(__file__).resolve().parent
PREFIX='cti15ing_'
HOST='127.0.0.1'; PORT=55433; DB='cti_platformu_vt'
GROUPS={'collect':'cti_ingest_service','validate':'cti_stix_validator_service','import':'cti_v2_import_service','reader':'cti_tenant_reader'}
SUFFIX={'collect':'c','validate':'v','import':'i','reader':'r'}
RPC={'collect':('v2_collect_taxii_page(text)',),'validate':('v2_claim_validation(integer,integer)','v2_finish_validation(bigint,uuid,jsonb,boolean,jsonb)'), 'import':('v2_claim_import(integer,integer)','v2_finish_import(bigint,uuid)'),'reader':()}
GATE='cti.v2_mitre_review_gate_app'; MANIFEST='cti.v2_mitre_local_read_app'; EVENTS='cti.v2_mitre_review_events_app'
SOURCE_HASH='8220e9da74a383adeccba1cad90aae4f6db7d8fe66dd03d9077987c579aef88f'
SCOPE='T166 retained rehearsal clone; actual SCRAM worker core; local replay, validation/import/duplicate, read committed gate invalidation; no main writes or live network'
UID=900000001651

def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def valid_name(name): return isinstance(name,str) and re.fullmatch(PREFIX+r'[0-9a-f]{16}',name) is not None

def sha(text): return hashlib.sha256(text.encode('utf-8')).hexdigest()

def page(objects):
    require(1<=len(objects)<=100 and all(isinstance(x,dict) for x in objects),'Invalid fixture size/type')
    raw=json.dumps({'objects':objects,'more':False},ensure_ascii=False,separators=(',',':'))
    return raw,sha(raw)

def core_text(text):
    require(sha(text)==SOURCE_HASH,'Original worker source hash differs; inspect actual file')
    return text[:text.index('\ndef main():')].replace("DB='cti_platformu_vt'\nPORT=5432\nUSERS={'collect':'cti_collector_login','validate':'cti_validator_login','import':'cti_importer_login'}\n",'')

def verify_core():
    original=(ROOT/'CTI_33_0_Aktarim_Koprusu'/'cti_worker_live.py').read_text(encoding='utf-8')
    require(core_text(original)==(ROOT/'cti15_worker_core.py').read_text(encoding='utf-8'),'Worker core differs')
    require(version('stix2-validator')=='3.3.2','Existing stix2-validator 3.3.2 required; no auto-install')

def verify_receipt(r,e,run_id,api_version,scope):
    require(r=={'scope':scope,'run_id':run_id,'main_identity':e['main_identity'],'user_id':e['user_id'],'vault_sha256':e['vault_sha256'],'main_snapshot':e['main_snapshot'],'extra_acl_digest':e['extra_acl_digest'],'api_version':api_version},'T165 receipt mismatch')

def verify_baseline(before,m,h,run_id):
    require(m['run_id']==h['run_id']==run_id and m['source_snapshot']==h['source_snapshot'] and before[0]==m['rehearsal_snapshot']==h['rehearsal_snapshot'],'T157/T158 retained baseline mismatch')
    require(len(before[0]['data'])==59 and before[0]['data']['users'][0]==0,'Wrong retained DB inventory')

def one(c,q,p=()): return c.execute(q,p).fetchone()[0]

def denied(c,q,p=()):
    import psycopg
    try: c.execute(q,p)
    except psycopg.Error as e:
        require(e.sqlstate=='42501','Expected privilege denial, received '+str(e.sqlstate)); return
    raise RuntimeError('Unexpected allowed service operation')

def check_counts(result,expected):
    require(result['counts']==expected and result['processed']==sum(expected.values()),'Unexpected worker outcome counts')

def identity(c,name,role,oid):
    row=c.execute("SELECT current_database(),current_setting('port'),session_user,current_user,(SELECT oid FROM pg_database WHERE datname=current_database()),inet_server_addr()::text,current_setting('transaction_isolation'),current_setting('transaction_read_only')").fetchone()
    require(row[:5]==(name,str(PORT),role,role,oid) and row[5] in (HOST,HOST+'/32') and row[6:]==('read committed','off'),'Wrong service connection identity')

def actor_connect(name,role,pw,oid):
    import psycopg
    require(valid_name(name) and role in {name+'_'+s for s in SUFFIX.values()},'Unsafe worker target')
    c=psycopg.connect(host=HOST,hostaddr=HOST,port=PORT,dbname=name,user=role,password=pw,require_auth='scram-sha-256',autocommit=True,connect_timeout=10,options=r'-c default_transaction_isolation=read\ committed -c default_transaction_read_only=off -c statement_timeout=180000 -c lock_timeout=10000',application_name='cti15_isolated_worker')
    try: identity(c,name,role,oid)
    except BaseException: c.close();raise
    return c

def seed(admin,name,roles,passwords,tag):
    from psycopg import sql
    from api.provision_auth_fixtures_dev import scram_verifier
    require(one(admin,'SELECT count(*) FROM cti.users')==0,'Unexpected clone users')
    with admin.transaction():
        for stage,role in roles.items():
            admin.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} VALID UNTIL {} INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 3').format(sql.Identifier(role),sql.Literal(scram_verifier(passwords[stage])),sql.Literal(one(admin,"SELECT clock_timestamp()+interval '2 hours'").isoformat())))
            admin.execute(sql.SQL('COMMENT ON ROLE {} IS {}').format(sql.Identifier(role),sql.Literal(tag)))
            admin.execute(sql.SQL('GRANT {} TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(GROUPS[stage]),sql.Identifier(role)))
            admin.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(name),sql.Identifier(role)))
        admin.execute("INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES (%s,1,'cti15-proof@example.invalid','cti15-isolated-proof',true)",(UID,))
        admin.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) SELECT rolname,%s,true,oid FROM pg_roles WHERE rolname=%s',(UID,roles['reader']))
        admin.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,1,true)',(UID,))
        admin.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,1,id FROM cti.roles WHERE name='CTI v2 Viewer'",(UID,))

def choose_fixture(admin,validate):
    # Use an existing single-version, manifest-marked SDO for exact duplicate replay.
    rows=admin.execute("""SELECT v.version_id,v.payload FROM cti.stix_object_versions v JOIN cti.v2_mitre_local_read_app a ON a.version_id=v.version_id WHERE v.payload->>'type' IN ('identity','attack-pattern') AND NOT EXISTS(SELECT 1 FROM cti.stix_object_versions w WHERE w.stix_id=v.stix_id AND w.version_id<>v.version_id) ORDER BY v.version_id LIMIT 60""").fetchall()
    fresh={'type':'identity','spec_version':'2.1','id':'identity--'+str(uuid.uuid4()),'created':'2026-01-01T00:00:00.000Z','modified':'2026-01-01T00:00:00.000Z','name':'CTI15 disposable synthetic identity','identity_class':'organization','object_marking_refs':['marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168']}
    require(validate(fresh)==(True,[]),'Synthetic identity not strict-valid; inspect validator locally')
    require(not one(admin,'SELECT EXISTS(SELECT 1 FROM cti.stix_objects WHERE stix_id=%s)',(fresh['id'],)),'Fixture ID collision')
    for vid,payload in rows:
        if validate(payload)==(True,[]): return vid,payload,fresh
    raise RuntimeError('No suitable strict-valid single-version SDO; inspect validator locally')

def inactive_precheck(admin,cluster,name):
    from cti14_app_actor_proof import guard
    from cti14_mitre_install import check_inactive
    guard(admin,cluster,name)
    require(admin.autocommit is True,'Expected autocommit clone administrator')
    # check_inactive uses SET LOCAL SESSION AUTHORIZATION. It must run
    # in one explicit transaction, never as independent autocommit statements.
    with admin.transaction():
        admin.execute('SET TRANSACTION READ ONLY')
        admin.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
        require(admin.execute('SELECT session_user,current_user,cti.v2_actor_id()').fetchone()==('cti_tenant_reader','cti_tenant_reader',None),'Unbound test session identity mismatch')
        admin.execute('RESET SESSION AUTHORIZATION')
        check_inactive(admin)
        require(admin.execute('SELECT session_user,current_user').fetchone()==('postgres','postgres'),'Admin identity not restored')
    guard(admin,cluster,name)
    print('T166A1 PASS - inactive MITRE and unbound ACL checks in explicit transaction; admin restored',flush=True)

def check_reader_acl(reader):
    require(one(reader,"SELECT NOT EXISTS(SELECT 1 FROM unnest(%s::text[]) n(t) WHERE has_table_privilege(session_user,n.t,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,n.t,'SELECT,INSERT,UPDATE'))",([GATE,MANIFEST,EVENTS],)) is True,'Bound reader has unexpected direct MITRE ACL')
    for table in (GATE,MANIFEST,EVENTS):
        denied(reader,'SELECT * FROM '+table+' LIMIT 1')

def proof(admin,cluster,name,oid,roles,passwords):
    from cti14_app_actor_proof import guard
    from psycopg.types.json import Jsonb
    from cti15_worker_core import run,validate
    guard(admin,cluster,name)
    require(one(admin,'SELECT count(*) FROM cti.stix_object_versions')==31799 and one(admin,'SELECT count(*) FROM cti.stix_ingestion_items WHERE status IN (\'queued\',\'validated\')')==0 and one(admin,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'Existing queue not empty')
    require(admin.execute('SELECT enabled FROM cti.data_sources WHERE id=1').fetchone()==(False,),'Source must initially be disabled')
    vid,payload,fresh=choose_fixture(admin,validate)
    raw,h=page([payload,fresh,{}]); require(validate({})[0] is False,'Invalid STIX fixture unexpectedly valid')
    with ExitStack() as stack:
        cs={s:stack.enter_context(actor_connect(name,r,passwords[s],oid)) for s,r in roles.items()}
        co,va,im,rd=(cs[s] for s in ('collect','validate','import','reader'))
        for stage,c in cs.items():
            for allowed,fs in RPC.items():
                for f in fs:require(one(c,'SELECT has_function_privilege(current_user,%s,\'EXECUTE\')',('cti.'+f,))==(stage==allowed),'Worker RPC ACL mismatch')
            if stage!='reader':denied(c,'SELECT * FROM cti.raw_documents LIMIT 1')
        require(one(rd,'SELECT cti.v2_actor_id()')==UID,'Wrong viewer identity')
        check_reader_acl(rd)
        require(one(rd,'SELECT cti.v2_can_read_version(%s)',(vid,)) is False,'Inactive gate exposed sample')
        denied(co,'SELECT cti.v2_collect_taxii_page(%s)',(raw,))
        print('T166B PASS - three SCRAM service actors, reader identity, RPC isolation and disabled source denial',flush=True)
        admin.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
        admin.execute('UPDATE '+GATE+" SET active=true,reviewed_at=statement_timestamp(),valid_until=statement_timestamp()+interval '10 minutes',invalidated_at=NULL,invalidation_reason=NULL WHERE singleton")
        require(one(rd,'SELECT cti.v2_can_read_version(%s)',(vid,)) is True and one(rd,'SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(vid,))==1,'Synthetic gate did not open')
        # Actual collection in an explicit transaction; reader uses another SCRAM session.
        with co.transaction():
            q=run(co,'collect',1,raw,h,Jsonb)
            require(q['status']=='queued' and q['count']==3,'First page not queued')
            require(one(rd,'SELECT cti.v2_can_read_version(%s)',(vid,)) is True,'Reader unexpectedly saw uncommitted invalidation')
        require(one(rd,'SELECT cti.v2_can_read_version(%s)',(vid,)) is False and one(rd,'SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(vid,))==0,'Postcommit MITRE invalidation failed')
        require(admin.execute('SELECT active,invalidation_reason FROM '+GATE+' WHERE singleton').fetchone()==(False,'cti.raw_documents:INSERT'),'Wrong invalidation reason')
        require(one(admin,"SELECT count(*) FROM cti.v2_mitre_review_events_app WHERE NOT active AND invalidation_reason='cti.raw_documents:INSERT' AND db_session_user=%s",(roles['collect'],))==1,'Invalidation event missing')
        again=run(co,'collect',1,raw,h,Jsonb)
        require(again['status']=='already_queued' and all(again[k]==q[k] for k in ('document_id','run_id','count')),'Page replay not idempotent')
        print('T166C PASS - actual collection, separate reader before/after commit, gate invalidated, exact page replay',flush=True)
        check_counts(run(va,'validate',10,wrap=Jsonb),{'validated':2,'rejected':1})
        check_counts(run(im,'import',10,wrap=Jsonb),{'duplicate':1,'imported':1})
        check_counts(run(va,'validate',10,wrap=Jsonb),{});check_counts(run(im,'import',10,wrap=Jsonb),{})
        require(admin.execute('SELECT status,processed_count,fetched_count FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()==('partial',3,3),'Run finalization mismatch')
        rows=admin.execute('SELECT item_index,status,imported_version_id FROM cti.stix_ingestion_items WHERE document_id=%s ORDER BY item_index',(q['document_id'],)).fetchall()
        require(len(rows)==3 and rows[0]==(0,'duplicate',vid) and rows[1][:2]==(1,'imported') and rows[2]==(2,'rejected',None),'Unexpected item status or linkage')
        new=rows[1][2];require(new is not None and new!=vid,'New version missing')
        require(admin.execute('SELECT owner_organization_id,visibility,redistribution_allowed FROM cti.object_access_policies WHERE version_id=%s',(new,)).fetchone()==(1,'private',False),'New policy unsafe')
        require(one(admin,'SELECT count(*) FROM cti.stix_object_versions')==31800,'Version count mismatch')
        require(one(admin,'SELECT count(*) FROM cti.object_sources WHERE document_id=%s AND version_id IN (%s,%s)',(q['document_id'],vid,new))==2,'Source linkage mismatch')
        require(one(admin,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'Work leases remain')
        expected={('collect','queued',1),('collect','already_queued',1),('validate','claimed',3),('validate','validated',2),('validate','rejected',1),('import','claimed',2),('import','duplicate',1),('import','imported',1)}
        events=admin.execute('SELECT stage,event,count(*),actor::text FROM cti.v2_ingest_service_events WHERE actor::text=ANY(%s) GROUP BY 1,2,4',(list(roles.values()),)).fetchall()
        require(set(events)=={(s,event,n,roles[s]) for s,event,n in expected},'Service audit counts or identity mismatch')
        require(one(rd,'SELECT cti.v2_can_read_version(%s)',(vid,)) is False and one(rd,'SELECT cti.v2_can_read_version(%s)',(new,)) is False,'Marked object exposed after invalidation')
        require(one(rd,'SELECT count(*) FROM cti.stix_object_versions')==1,'Unexpected final viewer visibility')
        admin.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
        denied(co,'SELECT cti.v2_collect_taxii_page(%s)',(raw,))
        print('T166D PASS - strict validation, duplicate/new import, rejected item, partial run, source links, audit and private access',flush=True)

def main():
    import cti14_main_runtime as rt, cti15_runtime_e2e as life, cti14_hba_scope as hba, cti14_main_cutover as cut
    from cti14_restore_rehearsal import run as pgctl
    from cti14_http_proof import collect_rehearsal
    from cti14_app_actor_proof import connect,guard
    from psycopg import sql
    ctx=rt.context();out,_,_,_,e,_=ctx;root=out.parent;cluster=root/'cluster';done=out/'stage15_pipeline_e2e_accepted.json'
    require(not done.exists(),'T166 already accepted')
    require((cluster/'PG_VERSION').read_text().strip()=='18' and cluster.resolve().parent==root.resolve() and not life.port_open(PORT),'Wrong or running rehearsal cluster')
    verify_core();verify_receipt(hba.read_json(out/'stage15_runtime_e2e_accepted.json'),e,rt.RUN_ID,rt.VERSION,life.SCOPE)
    require(input('Type PROVE-PIPELINE-E2E-15: ').strip()=='PROVE-PIPELINE-E2E-15','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): ');pw=getpass.getpass('SECOND rehearsal postgres password: ')
    life.check_main(ctx,mainpw)
    m=hba.read_json(root/'mitre_install_rehearsal.json');h=hba.read_json(root/'http_actor_proof.json')
    name=PREFIX+secrets.token_hex(8);require(valid_name(name),'Invalid generated clone')
    tag='CTI15 isolated pipeline '+name;roles={s:name+'_'+suffix for s,suffix in SUFFIX.items()};passwords={s:secrets.token_urlsafe(40) for s in roles};started=False
    try:
        pgctl('pg_ctl',['-D',cluster,'-l',root/'stage15_pipeline_server.log','-o',f'-p {PORT} -h {HOST}','-w','start']);started=True
        before=collect_rehearsal(pw,cluster);verify_baseline(before,m,h,rt.RUN_ID)
        with connect(pw,'postgres',True) as ctl:
            guard(ctl,cluster,'postgres')
            require(not one(ctl,'SELECT EXISTS(SELECT 1 FROM pg_database WHERE left(datname,%s)=%s)',(len(PREFIX),PREFIX)) and not one(ctl,'SELECT EXISTS(SELECT 1 FROM pg_roles WHERE left(rolname,%s)=%s)',(len(PREFIX),PREFIX)),'Prior proof residue; inspect')
            print('Creating disposable rehearsal clone:',name,flush=True)
            ctl.execute(sql.SQL('CREATE DATABASE {} TEMPLATE {} ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(DB)))
            oid=one(ctl,'SELECT oid FROM pg_database WHERE datname=%s',(name,))
            ctl.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal(tag)))
            try:
                ctl.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
                ctl.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
                print('T166A PASS - T165 main and T157/T158 rehearsal baseline; isolated clone created',flush=True)
                with connect(pw,name,True) as admin:
                    inactive_precheck(admin,cluster,name);seed(admin,name,roles,passwords,tag);proof(admin,cluster,name,oid,roles,passwords)
            finally:
                guard(ctl,cluster,'postgres')
                require(ctl.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,tag),'Clone identity mismatch; manual inspection')
                ctl.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                for role in roles.values():
                    row=ctl.execute("SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname=%s",(role,)).fetchone()
                    if row is not None:
                        require(row==(tag,),'Role marker mismatch; manual inspection')
                        ctl.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))
                print('T166E PASS - owned clone and temporary roles removed',flush=True)
                require(collect_rehearsal(pw,cluster)==before,'Retained rehearsal state changed')
                print('T166E2 PASS - retained rehearsal full snapshot and extra ACL unchanged',flush=True)
    finally:
        if started:pgctl('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        life.check_main(ctx,mainpw)
        print('T166F PASS - main state, HBA and inactive MITRE unchanged; rehearsal stopped',flush=True)
    cut.write_new(done,{'scope':SCOPE,'run_id':rt.RUN_ID,'main_identity':e['main_identity'],'main_snapshot':e['main_snapshot'],'rehearsal_snapshot':before[0],'worker_sha256':SOURCE_HASH})
    print('STAGE 15 ISOLATED PIPELINE AND COMMIT INVALIDATION VERIFIED - FINAL ACCEPTANCE PENDING',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',str(exc) if type(exc) is RuntimeError else type(exc).__name__+(' SQLSTATE='+str(exc.sqlstate) if getattr(exc,'sqlstate',None) else ''))
        print('Stop; preserve private records. Never delete main or retained rehearsal, rerun blindly, or share credentials.')
        raise SystemExit(1) from None
