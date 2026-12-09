"""30.11 one-time local admin import; bounded committed batches, no publication."""
import getpass, json, secrets, shutil, socket, tempfile, traceback, uuid, os
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_30_10_prova as q
from cti_30_10_prova import (p,h,SOURCE,BATCH,EXPECTED_HASHES,scalar,guard,quiet,roles,initial,load,verify,inventory,data_fingerprints,sequences,file_hash,need)
BASE=Path(__file__).resolve().parent
PRIOR=BASE.parent.parent/'CTI_30_10_Prova_Yedegi_20261203_111526'
SUCCESS='local_30_11_bulk_import_verified'

def persist(path,report):
    temp=path.with_suffix('.tmp')
    with temp.open('w',encoding='utf-8') as f:
        json.dump(report,f,ensure_ascii=False,indent=2); f.flush(); os.fsync(f.fileno())
    os.replace(temp,path)

def silent_quiet(c):
    c.execute('SELECT pg_stat_clear_snapshot()')
    if scalar(c,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'") or scalar(c,'SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()'):
        raise RuntimeError('Concurrent client or prepared transaction; stop; inspect committed batches')

def live_import(c,cluster_id,records,old,docs,license_text,m,batch_tx):
    # Live-only target; caller must hold the maintenance gate.
    guard(c,5432,SOURCE,cluster_id)
    seen=dict(old); all_stats=Counter(); report=[]
    for d,raw,env,objs,meta in docs:
        guard(c,5432,SOURCE,cluster_id)
        with batch_tx():
            conf={'cti_management_scope':'platform_managed','license_review_status':'pending','release':'20.1','commit':p.COMMIT,'domain':d,'license_url':m['files']['LICENSE.txt']['url'],'license_sha256':EXPECTED_HASHES['LICENSE.txt'],'bundle_sha256':meta['sha256'],'acquisition':'pinned_stix_bundle','publication_allowed':False}
            source=scalar(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,license_info,redistribution_allowed,config) VALUES(1,%s,'stix_bundle',%s,false,%s,false,%s) RETURNING id",('MITRE ATT&CK '+d+' Bundle',meta['url'],license_text,Jsonb(conf)))
            run=scalar(c,"INSERT INTO cti.collection_runs(source_id,status) VALUES(%s,'running') RETURNING id",(source,))
            doc=scalar(c,'INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,title,fetched_at,raw_payload,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',(source,run,meta['sha256'],meta['url'],d+' ATT&CK 20.1',datetime.fromisoformat(meta['retrieved_at']),Jsonb(env),raw.decode('utf-8'),meta['sha256']))
        stats=Counter()
        for start in range(0,len(objs),BATCH):
            batch=objs[start:start+BATCH]
            with batch_tx():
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
        with batch_tx():
            c.execute("UPDATE cti.collection_runs SET status='completed',finished_at=GREATEST(clock_timestamp(),started_at) WHERE id=%s",(run,))
            audit=scalar(c,"INSERT INTO cti.audit_logs(organization_id,action,target_type,target_id,actor_kind,event_status,request_id,metadata) VALUES(1,'platform.local_bundle.import','collection_run',%s,'system','success',%s,%s) RETURNING id",(str(run),uuid.uuid4(),Jsonb({'source_id':source,'document_id':doc,'sha256':meta['sha256'],'commit':p.COMMIT,'scope':'local_administrator_import','counts':dict(stats),'publication_granted':False,'validation':'verified_3.3.2_cache'})))
        report.append({'domain':d,'source':source,'run':run,'document':doc,'audit':audit,'stats':dict(stats)}); all_stats.update(stats)
    need(all_stats=={'imported':31771,'duplicate':204} and len(seen)==31796 and len(set(seen.values()))==31796,'31771 new versions / 204 duplicate occurrences / 31796 unique versions')
    return seen,report

def main():
    print('CTI 30.11 | LIVE PRIVATE BULK IMPORT | BATCH COMMITS | NO PUBLICATION',flush=True)
    records,origins,m,prev,license_text,docs=load()
    prior=p.read(PRIOR/'report.json')
    need(prior['status']=='isolated_bulk_import_verified' and prior['live_writes'] is False and prior['isolated_cleanup'] is True and prior['versions']==31799 and prior['source_hashes']==EXPECTED_HASHES,'30.10 successful rehearsal report')
    need(prior['backup_sha256']==file_hash(PRIOR/'cti_platformu_vt_before_30_10.backup'),'30.10 rehearsal backup intact')
    need([r['stats'] for r in prior['domains']]==[{'imported':26674,'duplicate':25},{'imported':2644,'duplicate':62},{'imported':2453,'duplicate':117}],'30.10 exact rehearsal counts')
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'; need(user=='postgres','local administrator')
    password=getpass.getpass('PostgreSQL sifresi: ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    with socket.socket() as s: s.bind((h.HOST,h.PORT))
    need(shutil.disk_usage(tempfile.gettempdir()).free>=2*1024**3,'at least 2 GiB free in temporary drive')
    backup=BASE.parent.parent/('CTI_30_11_Aktarim_Yedegi_'+datetime.now().strftime('%Y%m%d_%H%M%S')); backup.mkdir(exist_ok=False)
    dump=backup/'cti_platformu_vt_before_30_11.backup'; report_path=backup/'report.json'
    report={'status':'preflight_not_started','live_write_attempted':False,'confirmed_batch_commits':0,'source_hashes':EXPECTED_HASHES,'prior_rehearsal':str(PRIOR)}
    persist(report_path,report)
    temp=Path(tempfile.mkdtemp(prefix='cti311_')); data=temp/'cluster'; pwfile=temp/'pw.txt'; started=False; cleanup=True; localpw=secrets.token_urlsafe(40)
    def live(readonly):
        return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user=user,password=password,autocommit=True,connect_timeout=8,options='-c default_transaction_read_only='+('on' if readonly else 'off')+' -c statement_timeout=120000 -c lock_timeout=10000')
    try:
        with live(True) as c,c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); sid=scalar(c,'SELECT system_identifier FROM pg_control_system()'); guard(c,5432,SOURCE,sid); need(scalar(c,'SHOW transaction_read_only')=='on','source read only'); quiet(c)
            dbdir=Path(scalar(c,'SHOW data_directory')); need(shutil.disk_usage(dbdir).free>=2*1024**3,'at least 2 GiB free on database drive')
            old=initial(c,records,prev); roledata=roles(c)
            cols={}
            for t,col in c.execute("SELECT a.table_name,a.column_name FROM information_schema.columns a JOIN pg_tables b ON b.schemaname=a.table_schema AND b.tablename=a.table_name WHERE a.table_schema='cti' ORDER BY a.table_name,a.ordinal_position").fetchall(): cols.setdefault(t,[]).append(col)
            need(len(cols)==52,'52 original tables captured')
            before=data_fingerprints(c,cols); seq=sequences(c); inv=inventory(c); snap=scalar(c,'SELECT pg_export_snapshot()')
            h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U',user,'-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],password,timeout=300)
            need(dump.stat().st_size>0,'fresh full backup'); report['backup_sha256']=file_hash(dump)
            (backup/'role_metadata.json').write_text(json.dumps({'roles':roledata[0],'memberships':roledata[1]},indent=2),encoding='utf-8')
        print('YEDEK:',backup,flush=True); report['status']='backup_created'; persist(report_path,report)
        # Validate fresh backup by restoring it. The full import itself was already rehearsed in 30.10.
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
        need(file_hash(dump)==report['backup_sha256'],'fresh backup integrity before restore')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',dump],localpw,timeout=300)
        with clone(h.DB) as c:
            restored=inventory(c); need(all(restored.get(k)==v for k,v in inv.items() if k!='veritabani'),'restored inventory matches')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'fresh backup rows and sequences restored')
            need(initial(c,records,prev)==old,'restored plan matches')
        # Compare live snapshot against the *actual pre-rehearsal backup* too.
        with clone('postgres') as c:
            c.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(h.DB)))
            c.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(h.DB)))
        need(file_hash(PRIOR/'cti_platformu_vt_before_30_10.backup')==prior['backup_sha256'],'prior backup still intact')
        h.command([bins['pg_restore'],'-h',h.HOST,'-p',h.PORT,'-U','postgres','-d',h.DB,'--no-password','--exit-on-error','--single-transaction',PRIOR/'cti_platformu_vt_before_30_10.backup'],localpw,timeout=300)
        with clone(h.DB) as c:
            restored=inventory(c); need(all(restored.get(k)==v for k,v in inv.items() if k!='veritabani'),'same schema as successful 30.10 rehearsal baseline')
            need(data_fingerprints(c,cols)==before and sequences(c)==seq,'same original rows and sequences as successful rehearsal')
        need(p.read(PRIOR/'role_metadata.json')==p.read(backup/'role_metadata.json'),'same role metadata as successful rehearsal')
        h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop']); started=False
        report['status']='ready_for_explicit_confirmation'; persist(report_path,report)
        print('ONKONTROL BASARILI. 250 nesnelik kalici partiler; hata olursa onceki partiler kalabilir. Yalniz private veri. Otomatik tekrar yok.',flush=True)
        if input('Gercek aktarim icin ELS 30.11 AKTAR yaz: ').strip()!='ELS 30.11 AKTAR':
            report['status']='cancelled_no_live_writes'; return 0
        need(file_hash(dump)==report['backup_sha256'],'fresh backup still intact')
        with live(False) as c:
            guard(c,5432,SOURCE,sid); quiet(c)
            need(scalar(c,"SELECT pg_try_advisory_lock(hashtextextended('cti.iam.lifecycle.gate',0))") is True,'session lifecycle maintenance gate')
            lock=sql.SQL('LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT').format(sql.SQL(',').join(sql.Identifier('cti',t) for t in sorted(cols)))
            with c.transaction():
                c.execute(lock); quiet(c)
                need(inventory(c)==inv and roles(c)==roledata,'live schema and role state unchanged')
                need(data_fingerprints(c,cols)==before and sequences(c)==seq,'live rows and sequences unchanged since backup')
                need(initial(c,records,prev)==old,'live import plan unchanged')
            report['status']='live_batches_started'; report['live_write_attempted']=True; persist(report_path,report)
            @contextmanager
            def batch_tx():
                report['batch_in_progress']=True; persist(report_path,report)
                with c.transaction():
                    c.execute(lock); silent_quiet(c)
                    yield
                    silent_quiet(c)
                report['confirmed_batch_commits']+=1; report['batch_in_progress']=False; persist(report_path,report)
            seen,results=live_import(c,sid,records,old,docs,license_text,m,batch_tx)
            report['domains']=results; report['status']='all_batches_committed_verification_pending'; persist(report_path,report)
            with c.transaction():
                c.execute(lock); quiet(c)
                verify(c,records,origins,docs,seen,results,before,cols,inv,roledata,license_text)
                quiet(c)
            need(scalar(c,"SELECT pg_advisory_unlock(hashtextextended('cti.iam.lifecycle.gate',0))") is True,'maintenance gate released')
        with live(True) as c,c.transaction():
            c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); guard(c,5432,SOURCE,sid); quiet(c)
            verify(c,records,origins,docs,seen,results,before,cols,inv,roledata,license_text)
            quiet(c)
        report['status']=SUCCESS; report['versions']=31799
        print('AKTARIM BASARILI: 31771 new / 204 duplicates / 31799 total / 31796 private',flush=True)
    finally:
        if pwfile.exists(): pwfile.unlink()
        if started:
            try: h.command([bins['pg_ctl'],'-D',data,'-m','fast','-w','-t','30','stop'])
            except Exception: cleanup=False; print('STOP FAILED: preserve isolated folder',temp,flush=True)
        if cleanup: shutil.rmtree(temp)
        report['isolated_cleanup']=cleanup; persist(report_path,report)
        print('DURUM:',report['status'],'| backup:',backup,flush=True)
        print('LIMIT: bounded commits, private local admin import; prior validation cache; no license review, identities, service, publication or redistribution.',flush=True)
        if report['live_write_attempted'] and report['status']!=SUCCESS: print('TEKRAR CALISTIRMAYIN: onceki partiler kalici olabilir; salt okunur inceleme gerekli.',flush=True)
    return 0 if cleanup and report['status']==SUCCESS else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e)[:400] if isinstance(e,(RuntimeError,ValueError,AssertionError)) and not str(e).startswith(('pg_dump','pg_restore','pg_ctl','initdb')) else 'See last check',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
