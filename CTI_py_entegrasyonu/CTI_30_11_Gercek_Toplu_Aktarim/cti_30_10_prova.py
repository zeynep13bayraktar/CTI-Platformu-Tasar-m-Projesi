"""Private batch import rehearsal, isolated PostgreSQL cluster ONLY."""
import getpass, hashlib, json, secrets, shutil, socket, tempfile, traceback, uuid
from collections import Counter
from datetime import datetime
from pathlib import Path
import cti_30_9_onkontrol as p
import cti_v2_concurrency_test as h
from cti_v2_gecis_provasi import inventory, data_fingerprints, sequences, file_hash, need
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
BASE=Path(__file__).resolve().parent
SOURCE='cti_platformu_vt'
BATCH=250
EXPECTED_HASHES={'LICENSE.txt':'738144f7fb054722a4ef9d3367c51710341dc12fc574c6ac3a41daaaecd8bf5e','enterprise-attack.json':'539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5','mobile-attack.json':'632e2ec40848394f9873a7a3485fc32f92b861a4e7271f7e88e0cb02f11bb6af','ics-attack.json':'3f6448369f9135ade84ff6437479441530d0b262f910dca991879a7146b524ff'}
EMPTY=('users','v2_db_actor_bindings','v2_org_user_roles','v2_common_source_reviews','v2_common_intel_approvals','organization_object_grants','taxii_release_decisions','user_roles','v2_authority_custodians','v2_operator_authorizations')
CHANGED={'data_sources','collection_runs','raw_documents','stix_objects','stix_object_versions','object_sources','object_access_policies','relationship_index','reference_index','object_markings','external_references','stix_ingestion_items','audit_logs'}
scalar=h.scalar

def guard(c,port,db,sid):
    need(c.execute("SELECT current_database(),current_user,session_user,current_setting('port'),(SELECT system_identifier FROM pg_control_system()),current_setting('server_version_num')::int/10000").fetchone()==(db,'postgres','postgres',str(port),sid,18),'expected cluster identity')

def quiet(c):
    c.execute('SELECT pg_stat_clear_snapshot()')
    need(scalar(c,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'")==0,'no other client sessions')
    need(scalar(c,'SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()')==0,'no prepared transactions')

def roles(c):
    r=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall(); names=[x[0] for x in r]
    need(set(h.ROLES)<=set(names) and not any(any(x[2:]) for x in r),'CTI roles non-elevated NOLOGIN')
    need(scalar(c,'SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND (rolconfig IS NOT NULL OR rolconnlimit<>-1 OR rolvaliduntil IS NOT NULL)',(names,))==0,'no special CTI role settings')
    m=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
    need(all(a in names and b in names for a,b,*_ in m),'no external CTI membership'); return r,m

def empty_and_owner(c):
    need(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'sole els platform owner')
    for t in EMPTY:
        need(scalar(c,sql.SQL('SELECT count(*) FROM cti.{}').format(sql.Identifier(t)))==0,'empty '+t)

def initial(c,records,previous):
    need(scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==52,'52 CTI tables'); empty_and_owner(c)
    need(c.execute('SELECT id,name,source_type,base_url,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()==[(1,'MITRE ATT&CK TAXII','taxii','https://attack-taxii.mitre.org/api/v21/',1,False,False)],'original source unchanged')
    for sig,e in p.read(BASE/'expected_functions.json').items():
        r=c.execute("""SELECT pg_get_functiondef(p.oid),pg_get_userbyid(p.proowner),p.prosecdef,
            EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
            has_function_privilege('cti_ingest_service',p.oid,'EXECUTE'),has_function_privilege('cti_tenant_reader',p.oid,'EXECUTE'),has_function_privilege('cti_stix_validator_service',p.oid,'EXECUTE') FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",('cti.'+sig,)).fetchone()
        need(r and p.t.sha(r[0].replace('\r\n','\n').strip().encode())==e['sha256'] and r[1]==e['owner'] and r[2]==e['definer'] and not any(r[3:6]) and r[6]==sig.startswith('submit_'),'unchanged function/ACL '+sig)
    rows=c.execute('SELECT v.version_id,v.stix_id,v.payload,a.owner_organization_id,a.visibility,a.redistribution_allowed FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies a ON a.version_id=v.version_id ORDER BY v.version_id').fetchall()
    need(len(rows)==28 and sorted(r[0] for r in rows if r[3] is None)==[4,5,6] and sum(tuple(r[3:])==(1,'private',False) for r in rows)==25,'28 existing / 25 private / 3 original orphans')
    stats,details=p.plan(records,rows,lambda row,o:scalar(c,'SELECT payload=%s FROM cti.stix_object_versions WHERE version_id=%s',(Jsonb(o),row[0])))
    need(stats=={'exact_existing_private_els':25,'new_id':31771} and {x['sha256']:x for x in details}=={x['sha256']:x for x in previous['items']},'exact 30.9 import plan reproduced')
    return {r[1]:r[0] for r in rows if r[3]==1}

def load():
    folder=BASE.parent/'CTI_30_8_MITRE_Bundle'/'evidence'/'attack-20.1'
    records,origins,m=p.load_bundles(folder); keys,ids=p.index(records)
    need(len(keys)==len(ids)==31796,'unique version keys and IDs')
    need({k:v['sha256'] for k,v in m['files'].items()}==EXPECTED_HASHES,'exact previous source hashes')
    prev=p.read(BASE.parent/'CTI_30_9_Aktarim_Onkontrol'/'reports'/'plan.json')
    need(len(prev['items'])==31796 and len({x['sha256'] for x in prev['items']})==31796,'complete 30.9 item plan')
    s=prev['summary']; need(s['status']=='read_only_preflight_complete_not_imported' and s['commit']==p.COMMIT and s['source_files_sha256']==EXPECTED_HASHES and s['publication_allowed'] is False,'30.9 plan identity')
    g=p.graph(records,ids); need(g['relationships']==25575 and not any(g[k] for k in ('missing_endpoint_ids','relationships_missing_endpoint','missing_marking_refs','granular_marking_objects')),'graph and marking integrity')
    license_text=(folder/'LICENSE.txt').read_bytes().decode('utf-8'); need(p.t.sha(license_text.encode('utf-8'))==EXPECTED_HASHES['LICENSE.txt'],'exact license retained')
    documents=[]
    for d in p.DOMAINS:
        raw=(folder/(d+'.json')).read_bytes(); need(p.t.sha(raw)==EXPECTED_HASHES[d+'.json'],'bundle exact '+d)
        env,objs=p.b.bundle_objects(raw); documents.append((d,raw,env,objs,m['files'][d+'.json']))
    return records,origins,m,prev,license_text,documents

def schema_only(inv):
    return {k:v for k,v in inv.items() if k not in ('veritabani','nesne_gorunurluk_sayilari','kaynak_sayilari')}

def verify_delta(before,after):
    for t in before:
        need(not (before[t]-after[t]) if t in CHANGED else before[t]==after[t],'original rows preserved: '+t)

def import_docs(c,cluster_id,records,old,docs,license_text,m):
    # This function refuses the live cluster even if called separately.
    guard(c,55432,h.DB,cluster_id)
    seen=dict(old); all_stats=Counter(); report=[]
    for d,raw,env,objs,meta in docs:
        guard(c,55432,h.DB,cluster_id)
        with c.transaction():
            conf={'cti_management_scope':'platform_managed','license_review_status':'pending','release':'20.1','commit':p.COMMIT,'domain':d,'license_url':m['files']['LICENSE.txt']['url'],'license_sha256':EXPECTED_HASHES['LICENSE.txt'],'bundle_sha256':meta['sha256'],'acquisition':'pinned_stix_bundle','publication_allowed':False}
            source=scalar(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,license_info,redistribution_allowed,config) VALUES(1,%s,'stix_bundle',%s,false,%s,false,%s) RETURNING id",('MITRE ATT&CK '+d+' Bundle',meta['url'],license_text,Jsonb(conf)))
            run=scalar(c,"INSERT INTO cti.collection_runs(source_id,status) VALUES(%s,'running') RETURNING id",(source,))
            doc=scalar(c,'INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,title,fetched_at,raw_payload,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',(source,run,meta['sha256'],meta['url'],d+' ATT&CK 20.1',datetime.fromisoformat(meta['retrieved_at']),Jsonb(env),raw.decode('utf-8'),meta['sha256']))
        stats=Counter()
        for start in range(0,len(objs),BATCH):
            batch=objs[start:start+BATCH]
            with c.transaction():
                with c.cursor() as cur:
                    cur.executemany("INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status) VALUES(%s,%s,%s,'queued')",[(doc,start+j,Jsonb(o)) for j,o in enumerate(batch)])
                items=c.execute('SELECT id,item_index FROM cti.stix_ingestion_items WHERE document_id=%s AND item_index>=%s AND item_index<%s ORDER BY item_index',(doc,start,start+len(batch))).fetchall()
                if [i for _,i in items]!=list(range(start,start+len(batch))): raise RuntimeError('queue batch mismatch')
                itemids=[i for i,_ in items]
                result=c.execute("SELECT id,cti.submit_stix_validation(id,candidate_payload,true,'[]'::jsonb) FROM cti.stix_ingestion_items WHERE id=ANY(%s)",(itemids,)).fetchall()
                if len(result)!=len(batch) or any(r['status']!='validated' for _,r in result): raise RuntimeError('validation submission failed')
                result=dict(c.execute('SELECT id,cti.import_validated_stix_item(id) FROM cti.stix_ingestion_items WHERE id=ANY(%s)',(itemids,)).fetchall())
                for (item,_),obj in zip(items,batch):
                    r=result[item]; oid=obj['id']; expected='duplicate' if oid in seen else 'imported'
                    if r['status']!=expected or not isinstance(r.get('version_id'),int) or (oid in seen and seen[oid]!=r['version_id']): raise RuntimeError('unexpected import status/version: '+oid)
                    seen[oid]=r['version_id']; stats[expected]+=1
                c.execute('UPDATE cti.collection_runs SET fetched_count=%s,processed_count=%s WHERE id=%s',(start+len(batch),start+len(batch),run))
            if (start+len(batch))%1000==0 or start+len(batch)==len(objs): print('IMPORT:',d,start+len(batch),'/',len(objs),'|',dict(stats),flush=True)
        with c.transaction():
            c.execute("UPDATE cti.collection_runs SET status='completed',finished_at=GREATEST(clock_timestamp(),started_at) WHERE id=%s",(run,))
            audit=scalar(c,"INSERT INTO cti.audit_logs(organization_id,action,target_type,target_id,actor_kind,event_status,request_id,metadata) VALUES(1,'platform.local_bundle.import','collection_run',%s,'system','success',%s,%s) RETURNING id",(str(run),uuid.uuid4(),Jsonb({'source_id':source,'document_id':doc,'sha256':meta['sha256'],'commit':p.COMMIT,'scope':'isolated_rehearsal','counts':dict(stats),'publication_granted':False,'validation':'verified_3.3.2_cache'})))
        report.append({'domain':d,'source':source,'run':run,'document':doc,'audit':audit,'stats':dict(stats)}); all_stats.update(stats)
    need(all_stats=={'imported':31771,'duplicate':204} and len(seen)==31796 and len(set(seen.values()))==31796,'31771 new versions / 204 duplicate occurrences / 31796 unique versions')
    return seen,report

def verify(c,records,origins,docs,seen,report,before,cols,inv,roledata,license_text):
    empty_and_owner(c)
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==31799,'31799 total versions')
    need(scalar(c,'SELECT count(*) FROM cti.object_access_policies')==31796 and scalar(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed AND embargo_until IS NULL")==31796,'31796 private els policies')
    need(c.execute('SELECT v.version_id FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies a ON a.version_id=v.version_id WHERE a.version_id IS NULL ORDER BY v.version_id').fetchall()==[(4,),(5,),(6,)],'three original orphans')
    need(scalar(c,'SELECT count(*) FROM cti.data_sources')==4 and scalar(c,'SELECT count(*) FROM cti.data_sources WHERE owner_organization_id=1 AND NOT enabled AND NOT redistribution_allowed')==4,'all four sources disabled / no redistribution')
    need(scalar(c,'SELECT count(*) FROM cti.collection_runs')==sum(before['collection_runs'].values())+3,'three new collection runs')
    need(scalar(c,'SELECT count(*) FROM cti.raw_documents')==sum(before['raw_documents'].values())+3,'three new raw documents')
    need(scalar(c,'SELECT count(*) FROM cti.audit_logs')==sum(before['audit_logs'].values())+3,'three audit events')
    for row,(d,raw,env,objs,meta) in zip(report,docs):
        doc=row['document']; source=row['source']; run=row['run']; audit=row['audit']
        need(c.execute('SELECT source_type,base_url,license_info,config->>\'license_review_status\' FROM cti.data_sources WHERE id=%s',(source,)).fetchone()==('stix_bundle',meta['url'],license_text,'pending'),'source metadata and exact license '+d)
        need(c.execute('SELECT status,fetched_count,processed_count FROM cti.collection_runs WHERE id=%s AND source_id=%s',(run,source)).fetchone()==('completed',len(objs),len(objs)),'completed run '+d)
        r=c.execute('SELECT raw_payload,raw_text,content_hash FROM cti.raw_documents WHERE id=%s AND source_id=%s AND run_id=%s',(doc,source,run)).fetchone()
        need(r and r[0]==env and r[1].encode('utf-8')==raw and r[2]==meta['sha256'],'exact original raw document '+d)
        del r
        actual=c.execute('''SELECT i.item_index,i.imported_version_id,i.status,i.validation_issues,i.candidate_payload=v.payload,
            i.candidate_payload FROM cti.stix_ingestion_items i JOIN cti.stix_object_versions v ON v.version_id=i.imported_version_id WHERE i.document_id=%s ORDER BY i.item_index''',(doc,)).fetchall()
        need(len(actual)==len(objs) and all(x[0]==i and x[1]==seen[o['id']] and x[2] in ('imported','duplicate') and x[3]==[] and x[4] is True and x[5]==o for i,(x,o) in enumerate(zip(actual,objs))),'queue/payload/version match '+d)
        need(Counter(x[2] for x in actual)==row['stats'],'queue status counts '+d); del actual
        links=c.execute("SELECT version_id FROM cti.object_sources WHERE document_id=%s AND extraction_method='validated_stix_import'",(doc,)).fetchall()
        need(Counter(x[0] for x in links)==Counter(seen[o['id']] for o in objs),'all provenance links '+d)
        need(scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE id=%s AND organization_id=1 AND action=\'platform.local_bundle.import\'',(audit,))==1,'audit '+d)
    need(scalar(c,'SELECT count(*) FROM cti.object_sources')==sum(before['object_sources'].values())+31975,'31975 new source links')
    need(scalar(c,'SELECT count(*) FROM cti.stix_ingestion_items')==sum(before['stix_ingestion_items'].values())+31975,'31975 new queue rows')
    expected={(seen[o['id']],o['relationship_type'],o['source_ref'],o['target_ref']) for o in records.values() if o['type']=='relationship'}
    actual=set(c.execute('SELECT version_id,relationship_type,source_ref,target_ref FROM cti.relationship_index WHERE version_id=ANY(%s)',(list(seen.values()),)).fetchall())
    need(actual==expected and len(actual)==25575,'25575 exact indexed relationships')
    need(scalar(c,'SELECT count(*) FROM cti.relationship_index r WHERE r.version_id=ANY(%s) AND (NOT EXISTS(SELECT 1 FROM cti.stix_objects o WHERE o.stix_id=r.source_ref) OR NOT EXISTS(SELECT 1 FROM cti.stix_objects o WHERE o.stix_id=r.target_ref))',(list(seen.values()),))==0,'no missing relationship endpoints')
    marks={(seen[o['id']],ref) for o in records.values() for ref in o.get('object_marking_refs',[])}
    need(set(c.execute('SELECT version_id,marking_ref FROM cti.object_markings WHERE version_id=ANY(%s)',(list(seen.values()),)).fetchall())==marks,'exact object marking index')
    # Verify other indices generated by existing import function.
    refs=set(); ext=set()
    for o in records.values():
        v=seen[o['id']]
        for k,val in o.items():
            if k=='object_marking_refs' or not k.endswith(('_ref','_refs')): continue
            if isinstance(val,str): refs.add((v,k,0,val))
            elif isinstance(val,list):
                for j,ref in enumerate(val):
                    if not isinstance(ref,str): raise RuntimeError('non-string reference index entry')
                    refs.add((v,k,j,ref))
        for j,e in enumerate(o.get('external_references',[])): ext.add((v,j,e.get('source_name'),e.get('external_id'),e.get('url'),e.get('description')))
    need(set(c.execute('SELECT version_id,field_name,item_index,referenced_stix_id FROM cti.reference_index WHERE version_id=ANY(%s)',(list(seen.values()),)).fetchall())==refs,'exact top-level reference index')
    need(set(c.execute('SELECT version_id,item_index,source_name,external_id,url,description FROM cti.external_references WHERE version_id=ANY(%s)',(list(seen.values()),)).fetchall())==ext,'exact external references')
    verify_delta(before,data_fingerprints(c,cols))
    need(schema_only(inventory(c))==schema_only(inv),'schema/ACL inventory unchanged apart from intended counts')
    need(roles(c)==roledata,'role state unchanged')
    with c.transaction(force_rollback=True):
        c.execute('SET LOCAL SESSION AUTHORIZATION cti_tenant_reader')
        need(scalar(c,'SELECT cti.v2_actor_id()') is None,'unbound reader')
        need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'unbound RLS denies all')
        need(scalar(c,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==0,'unbound list denies')
    need(scalar(c,'SELECT session_user')=='postgres','administrator restored')

def main():
    print('CTI 30.10 | ISOLATED PRIVATE BULK IMPORT | NO LIVE WRITES / NO NETWORK DOWNLOAD',flush=True)
    records,origins,m,prev,license_text,docs=load()
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'; need(user=='postgres','local administrator')
    password=getpass.getpass('PostgreSQL sifresi: ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    need(shutil.disk_usage(tempfile.gettempdir()).free>=2*1024**3,'at least 2 GiB free in temporary drive')
    backup=BASE.parent.parent/('CTI_30_10_Prova_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S')); backup.mkdir(exist_ok=False)
    dump=backup/'cti_platformu_vt_before_30_10.backup'; report={'status':'incomplete','live_writes':False,'source_hashes':EXPECTED_HASHES}
    temp=Path(tempfile.mkdtemp(prefix='cti310_')); data=temp/'cluster'; pwfile=temp/'pw.txt'; started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    try:
        with psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user=user,password=password,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=10000') as c:
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); sid=scalar(c,'SELECT system_identifier FROM pg_control_system()'); guard(c,5432,SOURCE,sid); need(scalar(c,'SHOW transaction_read_only')=='on','source read only'); quiet(c)
            old=initial(c,records,prev); roledata=roles(c)
            cols={}
            for t,col in c.execute("SELECT a.table_name,a.column_name FROM information_schema.columns a JOIN pg_tables b ON b.schemaname=a.table_schema AND b.tablename=a.table_name WHERE a.table_schema='cti' ORDER BY a.table_name,a.ordinal_position").fetchall(): cols.setdefault(t,[]).append(col)
            need(len(cols)==52,'52 original tables captured')
            before=data_fingerprints(c,cols); seq=sequences(c); inv=inventory(c); snap=scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U',user,'-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'fresh full backup'); report['backup_sha256']=file_hash(dump)
            (backup/'role_metadata.json').write_text(json.dumps({'roles':roledata[0],'memberships':roledata[1]},indent=2),encoding='utf-8')
        print('YEDEK:',backup,flush=True); del password
        pwfile.write_text(localpw+'\n',encoding='ascii'); h.command([bins['initdb'],'-D',data,'-U','postgres','--auth=scram-sha-256','--encoding=UTF8','--locale=C','--pwfile='+str(pwfile)])
        pwfile.unlink(); started=True
        h.command([bins['pg_ctl'],'-D',data,'-l',temp/'postgres.log','-o',f'-p {h.PORT} -h {h.HOST} -c statement_timeout=120000 -c lock_timeout=10000','-w','-t','30','start'])
        def clone(db):
            c=psycopg.connect(host=h.HOST,port=h.PORT,dbname=db,user='postgres',password=localpw,autocommit=True,connect_timeout=8)
            try:
                if scalar(c,'SELECT system_identifier FROM pg_control_system()')==sid or scalar(c,'SHOW port')!='55432' or Path(scalar(c,'SHOW data_directory')).resolve()!=data.resolve(): raise RuntimeError('wrong isolated cluster')
                return c
            except BaseException: c.close(); raise
        with clone('postgres') as c: h.prepare(c,*roledata,{})
        need(file_hash(dump)==report['backup_sha256'],'backup hash before restore')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(h.DB) as c:
            cid=scalar(c,'SELECT system_identifier FROM pg_control_system()'); guard(c,55432,h.DB,cid)
            restored=inventory(c); need(all(restored.get(k)==v for k,v in inv.items() if k!='veritabani'),'restored inventory matches')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'original rows and sequences restored')
            need(initial(c,records,prev)==old,'restored plan matches')
            seen,results=import_docs(c,cid,records,old,docs,license_text,m)
            with c.transaction(): verify(c,records,origins,docs,seen,results,before,cols,inv,roledata,license_text)
            report['domains']=results; report['status']='isolated_bulk_import_verified'; report['versions']=31799
        print('PROVA BASARILI: 31771 new / 204 duplicate occurrences / 31799 total / 31796 private',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: preserve isolated folder',temp,flush=True)
        if cleanup: shutil.rmtree(temp)
        report['isolated_cleanup']=cleanup
        (backup/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        print('DURUM:',report['status'],'| backup:',backup,flush=True)
        print('LIMIT: verified prior validation cache, isolated admin import only, no live writes / approval / publication / service.',flush=True)
    return 0 if cleanup and report['status']=='isolated_bulk_import_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e)[:400] if isinstance(e,(RuntimeError,ValueError,AssertionError,OSError)) and not str(e).startswith(('pg_dump','pg_restore','pg_ctl','initdb')) else 'See last check',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
