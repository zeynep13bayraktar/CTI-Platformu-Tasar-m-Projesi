"""Read-only effective ACL inventory. No function invocation, payload export, writes or network download."""
import getpass, hashlib, json
from pathlib import Path
from datetime import datetime, timezone
import psycopg
from psycopg.rows import dict_row

BASE=Path(__file__).resolve().parent
ROLES=('cti_ingest_service','cti_stix_validator_service','cti_validation_function_owner','cti_tenant_reader')
CORE=('data_sources','collection_runs','raw_documents','stix_ingestion_items','stix_objects','stix_object_versions','stix_version_conflicts','object_sources','object_access_policies','relationship_index','reference_index','external_references','object_markings','granular_markings_index','observable_index','audit_logs','taxii_sync_state')

def main():
    print('CTI 31.1 | EFFECTIVE SERVICE ACL INVENTORY | READ ONLY',flush=True)
    password=getpass.getpass('PostgreSQL sifresi (postgres): ')
    with psycopg.connect(host='127.0.0.1',port=5432,dbname='cti_platformu_vt',user='postgres',password=password,connect_timeout=8,autocommit=True,row_factory=dict_row,options='-c default_transaction_read_only=on -c statement_timeout=60000 -c lock_timeout=5000') as c,c.transaction():
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        def rows(q,args=None): return c.execute(q,args).fetchall()
        def one(q,args=None): return next(iter(c.execute(q,args).fetchone().values()))
        ident=rows("SELECT current_database() AS db, current_user AS usr, current_setting('port') AS port,current_setting('transaction_read_only') AS ro,current_setting('server_version_num')::int AS ver")[0]
        if (ident['db'],ident['usr'],ident['port'],ident['ro'])!=('cti_platformu_vt','postgres','5432','on') or not 180000<=ident['ver']<190000: raise RuntimeError('unexpected database / read-only identity')
        tables=rows("""SELECT c.oid, c.relname AS name, c.relkind::text AS kind,pg_get_userbyid(c.relowner) AS owner,c.relrowsecurity AS rls,c.relforcerowsecurity AS force_rls FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relkind IN ('r','p','v','m','S') ORDER BY c.relname""")
        roles=rows("""SELECT oid,rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreatedb,rolcreaterole,rolreplication,rolinherit FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY rolname""")
        if not set(ROLES)<=set(r['rolname'] for r in roles): raise RuntimeError('required service role missing')
        memberships=rows("""SELECT a.rolname AS granted_role,b.rolname AS member,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE left(a.rolname,4)='cti_' OR left(b.rolname,4)='cti_' ORDER BY 1,2""")
        funcs=rows("""SELECT p.oid,p.proname AS name,p.oid::regprocedure::text AS signature,pg_get_userbyid(p.proowner) AS owner,p.prosecdef AS definer,p.proconfig AS settings,pg_get_functiondef(p.oid) AS definition,EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.prokind IN ('f','p') ORDER BY p.oid::regprocedure::text""")
        # Table and column privileges are distinct; report both incl. inherited/PUBLIC grants.
        acl={}
        for role in ROLES:
            ts=rows("""SELECT c.relname AS name, array(SELECT v FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) v WHERE has_table_privilege(%s,c.oid,v)) AS privileges FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relkind IN ('r','p','v','m') ORDER BY c.relname""",(role,))
            cs=rows("""SELECT c.relname AS name,a.attname AS column, array(SELECT v FROM unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) v WHERE has_column_privilege(%s,c.oid,a.attnum,v)) AS privileges FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relkind IN ('r','p','v','m') AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum""",(role,))
            ss=rows("""SELECT c.relname AS name,array(SELECT v FROM unnest(ARRAY['USAGE','SELECT','UPDATE']) v WHERE has_sequence_privilege(%s,c.oid,v)) AS privileges FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND c.relkind='S' ORDER BY c.relname""",(role,))
            fs=rows("""SELECT p.oid::regprocedure::text AS signature FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE') ORDER BY 1""",(role,))
            base=rows("""SELECT has_database_privilege(%s,current_database(),'CONNECT') AS connect,has_schema_privilege(%s,'cti','USAGE') AS schema_usage,has_schema_privilege(%s,'cti','CREATE') AS schema_create,has_schema_privilege(%s,'public','CREATE') AS public_schema_create""",(role,)*4)[0]
            acl[role]={'database_schema':base,'tables':[r for r in ts if r['privileges']],'columns':[r for r in cs if r['privileges']],'sequences':[r for r in ss if r['privileges']],'execute':[r['signature'] for r in fs]}
            print('ROLE:',role,'| table ACL:',len(acl[role]['tables']),'| column ACL:',len(acl[role]['columns']),'| executable functions:',len(fs),flush=True)
        policies=rows("SELECT tablename,policyname,permissive,roles,cmd,qual,with_check FROM pg_policies WHERE schemaname='cti' ORDER BY tablename,policyname")
        columns=rows("SELECT table_name,column_name,data_type,is_nullable,column_default,is_identity FROM information_schema.columns WHERE table_schema='cti' ORDER BY table_name,ordinal_position")
        constraints=rows("SELECT c.conrelid::regclass::text AS table_name,c.conname,pg_get_constraintdef(c.oid) AS definition FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace WHERE n.nspname='cti' ORDER BY 1,2")
        triggers=rows("SELECT t.tgrelid::regclass::text AS table_name,t.tgname,pg_get_triggerdef(t.oid) AS definition FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND NOT t.tgisinternal ORDER BY 1,2")
        # Never export source config, payload, credentials, users or audit records.
        sources=rows('SELECT id,source_type,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id')
        counts={'tables':sum(t['kind'] in ('r','p') for t in tables),'versions':one('SELECT count(*) FROM cti.stix_object_versions'),'private_els':one("SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed"),'reviews':one('SELECT count(*) FROM cti.v2_common_source_reviews'),'approvals':one('SELECT count(*) FROM cti.v2_common_intel_approvals'),'users':one('SELECT count(*) FROM cti.users'),'sources':len(sources)}
        expected=json.loads((BASE/'expected_functions.json').read_text(encoding='utf-8'))
        checks={}
        for sig,e in expected.items():
            f=rows("SELECT pg_get_functiondef(p.oid) AS definition,pg_get_userbyid(p.proowner) AS owner,p.prosecdef AS definer FROM pg_proc p WHERE p.oid=to_regprocedure(%s)",('cti.'+sig,))
            if len(f)!=1: checks[sig]={'exists':False}; continue
            r=f[0]; checks[sig]={'exists':True,'definition_match':hashlib.sha256(r['definition'].replace('\r\n','\n').strip().encode()).hexdigest()==e['sha256'],'owner':r['owner'],'definer':r['definer'],'execute':{role:one('SELECT has_function_privilege(%s,to_regprocedure(%s),\'EXECUTE\')',(role,'cti.'+sig)) for role in ROLES}}
            print('FUNCTION:',sig,json.dumps(checks[sig],ensure_ascii=False),flush=True)
        print('COUNTS:',json.dumps(counts),flush=True)
        warnings=[]
        if counts!={'tables':52,'versions':31799,'private_els':31796,'reviews':0,'approvals':0,'users':0,'sources':4}: warnings.append('baseline counts changed; inspect before migration')
        if any(s['enabled'] or s['redistribution_allowed'] or s['owner_organization_id']!=1 for s in sources): warnings.append('source activation or ownership changed')
        for r in roles:
            if any(r[k] for k in ('rolcanlogin','rolsuper','rolbypassrls','rolcreatedb','rolcreaterole','rolreplication')): warnings.append('elevated/login CTI role: '+r['rolname'])
        for sig,x in checks.items():
            if not x.get('definition_match') or x.get('owner')!=expected[sig]['owner'] or x.get('definer')!=expected[sig]['definer']: warnings.append('function drift: '+sig)
        for role in ROLES[:2]:
            writes=[{'table':r['name'],'privileges':r['privileges']} for r in acl[role]['tables'] if any(v in r['privileges'] for v in ('INSERT','UPDATE','DELETE','TRUNCATE'))]
            colwrites=[r for r in acl[role]['columns'] if any(v in r['privileges'] for v in ('INSERT','UPDATE'))]
            print('DIRECT WRITES:',role,'| tables:',len(writes),'| columns:',len(colwrites),flush=True)
        # Keep hashes, not stored function bodies or role configuration.
        for f in funcs:
            f['definition_sha256']=hashlib.sha256(f.pop('definition').encode()).hexdigest()
        report={'status':'read_only_service_inventory_complete','identity':ident,'counts':counts,'sources':sources,'roles':roles,'memberships':memberships,'tables':tables,'effective_acl':acl,'function_checks':checks,'functions':funcs,'policies':policies,'columns':columns,'constraints':constraints,'triggers':triggers,'warnings':warnings,'limits':['effective ACL metadata, not runtime RLS or service tests','no credential or identity provisioning','no grants or source activation']}
    folder=BASE/'reports'; folder.mkdir(exist_ok=True)
    out=folder/('service_inventory_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    out.write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str),encoding='utf-8')
    print('WARNINGS:',json.dumps(warnings,ensure_ascii=False),flush=True)
    print('DURUM: read_only_service_inventory_complete | REPORT:',out,flush=True)
    print('LIMIT: no writes / grants / login / source activation / publication.',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e)[:240] if isinstance(e,RuntimeError) else 'Check connection and last output',flush=True)
        raise SystemExit(1)
