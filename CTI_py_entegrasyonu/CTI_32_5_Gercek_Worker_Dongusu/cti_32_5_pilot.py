"""One live HTTPS page, duplicate-only local service pilot, explicit activation."""
import sys, os, json, hashlib, subprocess, ssl, traceback, shutil
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler
from urllib.parse import urlencode
from collections import Counter
import taxii_format as taxii
from rate_control import Gate, exclusive
from cti_worker_live import USERS

BASE=Path(__file__).resolve().parent
ROOT=BASE.parent
PREV=ROOT/'CTI_32_4_Servis_Hesap_Kurulumu'
PRIOR=PREV/'reports'/'20261203_141802'/'report.json'
PREV_SHA='0be02d2ed6c3b89ceba34a708a43ba46a9509a984d12d64ed5cf0bbe065b19c3'
DB='cti_platformu_vt'; PORT=5432

def need(ok,label):
    if not ok: raise RuntimeError(label)
    print('OK:',label,flush=True)

def digest(b): return hashlib.sha256(b).hexdigest()

def fetch():
    url=taxii.API+'collections/'+taxii.COLLECTION+'/objects/?'+urlencode({'limit':100})
    req=Request(url,headers={'Accept':'application/taxii+json;version=2.1','User-Agent':'els-academic-pilot/0.32.5'})
    # Fixed HTTPS endpoint, normal CA/hostname checks; no redirects or proxies.
    opener=build_opener(ProxyHandler({}),taxii.NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(req,timeout=60) as r:
        need(r.status==200 and r.geturl()==url,'fixed HTTPS endpoint')
        need(r.headers.get('Content-Type','').split(';')[0].strip().lower()=='application/taxii+json','TAXII media type')
        raw=r.read(taxii.MAX_BYTES+1)
        need(len(raw)<=taxii.MAX_BYTES,'bounded page bytes')
        return raw,{'url':url,'received_at':datetime.now(timezone.utc).isoformat(),'headers':{k:r.headers.get(k) for k in ('Content-Type','X-TAXII-Date-Added-First','X-TAXII-Date-Added-Last','ETag')}}

def check_page(raw):
    text=raw.decode('utf-8')
    objs,_=taxii.parse(raw)
    need(1<=len(objs)<=100,'nonempty bounded TAXII page')
    need(all(isinstance(o.get('id'),str) and o['id'] for o in objs),'STIX ID present')
    need(len({o['id'] for o in objs})==len(objs),'unique IDs in pilot page')
    return text,objs

def run_worker(stage,pw,**extra):
    cfg={'user':USERS[stage],'database':DB,'port':PORT,'password':pw,**extra}
    # Do not give worker the administrator password or libpq environment.
    env={k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
    p=subprocess.run([sys.executable,str(BASE/'cti_worker_live.py'),stage,'--limit','100'],input=json.dumps(cfg),encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=900)
    try: r=json.loads(p.stdout)
    except (ValueError,TypeError): raise RuntimeError('invalid worker response: '+stage) from None
    need(isinstance(r,dict),'worker response '+stage)
    print('WORKER:',stage,json.dumps(r),flush=True)
    return p.returncode,r

def save(out,report):
    tmp=out/'report.tmp'; tmp.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8'); tmp.replace(out/'report.json')

def main():
    print('CTI 32.5 | ONE LIVE TAXII PAGE / DUPLICATE-ONLY PILOT | NO PUBLICATION',flush=True)
    need(PRIOR.is_file(),'32.4 report exists'); prior=json.loads(PRIOR.read_text(encoding='utf-8'))
    need(prior.get('status')=='local_32_4_service_logins_verified','32.4 verified')
    need(digest((PREV/'cti_32_4_devam.py').read_bytes())==PREV_SHA,'exact 32.4 helper')
    sys.path.insert(0,str(PREV))
    import cti_32_4_devam as h
    from cti_31_8_prova import h as pg, file_hash, data_fingerprints, table_columns
    from psycopg.types.json import Jsonb
    from psycopg import connect
    out=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); out.mkdir(parents=True,exist_ok=False)
    report={'status':'preflight_incomplete','source_activation_attempted':False,'publication_allowed':False}; save(out,report)
    pw=h.hidden('PostgreSQL sifresi (postgres): ')
    passwords={}
    sid=None; enabled=False
    def admin():
        return connect(host='127.0.0.1',port=PORT,dbname=DB,user='postgres',password=pw,autocommit=True,connect_timeout=8,options='-c statement_timeout=120000 -c lock_timeout=10000')
    def guard(c):
        h.identity(c,DB,PORT,sid); h.quiet(c); h.baseline(c)
        need(h.S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'54 tables')
        for t in ('v2_ingest_service_events','v2_ingest_work_leases'):
            need(h.S(c,'SELECT count(*) FROM cti.'+t)==0,'empty '+t)
        r,m=h.role_state(c); old=[x for x in r if x[0] not in h.ACCOUNTS]
        need(len(old)==26 and not any(any(x[2:]) for x in old),'26 original NOLOGIN non-elevated roles')
        h.verify_roles(c,old)
        path=h.S(c,'SHOW hba_file'); need(path==prior['hba_path'],'HBA path matches verified install')
        need(digest(h.raw_hba(c,path))==prior['candidate_hba_sha256'],'HBA hash unchanged')
        h.hba_rows(c)
        need(h.S(c,"SELECT base_url FROM cti.data_sources WHERE id=1")==taxii.API,'exact source URL')
    try:
        # Same persistent rate budget as 30.7B; never reset it.
        spool=ROOT/'CTI_30_7_MITRE_Toplayici'/'spool'
        need((spool/'mitre_rate_state.sqlite3').is_file(),'existing shared rate state')
        with exclusive(spool/'mitre_rate.lock'):
            with admin() as c:
                sid=h.S(c,'SELECT system_identifier FROM pg_control_system()'); guard(c)
                before=h.schema(c); acl=h.acl_extra(c); roles=h.role_state(c)
                cols=table_columns(c); protected_cols={t:cols[t] for t in ('stix_objects','stix_object_versions','object_access_policies')}
                protected=data_fingerprints(c,protected_cols)
                before_sources=c.execute('SELECT to_jsonb(s) FROM cti.data_sources s ORDER BY id').fetchall()
                before_counts={t:h.S(c,'SELECT count(*) FROM cti.'+t) for t in ('collection_runs','raw_documents','object_sources','stix_ingestion_items','stix_version_conflicts')}
            # Fresh page from the actual source, while database source stays disabled.
            gate=Gate(spool/'mitre_rate_state.sqlite3')
            try: raw,meta=gate.request(fetch)
            finally: gate.close()
            (out/'page.json').write_bytes(raw); sha=digest(raw); meta['sha256']=sha
            (out/'http_metadata.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
            text,objs=check_page(raw); n=len(objs)
            report.update(page_sha256=sha,page_count=n,status='network_page_saved_no_db_writes'); save(out,report)
            with admin() as c:
                guard(c)
                # A deliberately conservative first pilot: no new STIX versions allowed.
                for obj in objs:
                    hit=c.execute("SELECT v.version_id FROM cti.stix_object_versions v JOIN cti.object_access_policies p USING(version_id) WHERE v.stix_id=%s AND v.payload=%s AND p.owner_organization_id=1 AND p.visibility='private' AND NOT p.redistribution_allowed",(obj['id'],Jsonb(obj))).fetchall()
                    needrow=len(hit)==1
                    if not needrow: raise RuntimeError('page contains new/different/non-private item; saved for review, no activation')
                need(True,'all page items exactly match existing private els versions')
                need(h.S(c,"SELECT count(*) FROM cti.raw_documents WHERE source_id=1 AND external_key=%s",('v2.taxii.page.sha256:'+sha,))==0,'pilot page not already queued')
            for stage,name in USERS.items():
                passwords[stage]=h.hidden(name+' parola: ')
                with h.connect(DB,name,passwords[stage]) as w:
                    need(w.execute("SELECT current_user,session_user,current_database(),current_setting('port')").fetchone()==(name,name,DB,str(PORT)),'real login '+name)
            # New database-only backup, does not change or export passwords or HBA.
            with admin() as c,c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); guard(c)
                need(shutil.disk_usage(out).free>=2*1024**3,'2 GiB free for backup')
                bins=pg.binaries(); need(' 18.' in pg.command([bins['pg_dump'],'--version']),'PG18 tools')
                snap=h.S(c,'SELECT pg_export_snapshot()'); dump=out/'before_pilot.backup'
                pg.command([bins['pg_dump'],'-h','127.0.0.1','-p',PORT,'-U','postgres','-d',DB,'--no-password','-Fc','--snapshot='+snap,'-f',dump],pw,timeout=300)
                need(dump.stat().st_size>0,'backup saved'); pg.command([bins['pg_restore'],'--list',dump],timeout=120)
                report['backup_sha256']=file_hash(dump); save(out,report)
            print('Page saved and matches existing objects. Only source 1 will be temporarily activated.\nIf the process is forcibly killed, source 1 may stay enabled; no automatic rerun.',flush=True)
            need(input('Tek sayfalik gercek servis aktarimi icin ELS 32.5 PILOT yaz: ').strip()=='ELS 32.5 PILOT','explicit pilot approval')
            with admin() as c:
                guard(c); need(h.schema(c)==before and h.acl_extra(c)==acl and h.role_state(c)==roles,'schema and roles unchanged')
                need(all(h.S(c,'SELECT count(*) FROM cti.'+t)==v for t,v in before_counts.items()),'initial data counts unchanged')
                need(file_hash(dump)==report['backup_sha256'],'backup unchanged')
                need(data_fingerprints(c,protected_cols)==protected,'original STIX and private policies unchanged before activation')
                report.update(status='activation_pending',source_activation_attempted=True); save(out,report)
                enabled=True # also clean up on ambiguous commit
                with c.transaction():
                    c.execute('SELECT pg_advisory_xact_lock(3102,1)'); h.quiet(c)
                    need(c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1 AND NOT enabled AND NOT redistribution_allowed RETURNING id').fetchall()==[(1,)],'only source 1 temporarily enabled')
                report['status']='source_1_enabled_pilot_running'; save(out,report)
                rc,q=run_worker('collect',passwords['collect'],raw=text,sha256=sha)
                need(rc==0 and q.get('status')=='queued' and q.get('count')==n,'network page queued via actual collector')
                report.update(document_id=q['document_id'],run_id=q['run_id']); save(out,report)
                rc,v=run_worker('validate',passwords['validate']); report['validation']=v; save(out,report)
                need(rc==0 and v.get('counts')=={'validated':n},'fresh validation all objects')
                rc,i=run_worker('import',passwords['import']); report['import']=i; save(out,report)
                need(rc==0 and i.get('counts')=={'duplicate':n},'all exact duplicates; no new versions')
                did,rid=q['document_id'],q['run_id']
                need(c.execute('SELECT status,fetched_count,processed_count,finished_at IS NOT NULL FROM cti.collection_runs WHERE id=%s AND source_id=1',(rid,)).fetchone()==('completed',n,n,True),'run finalized')
                need(c.execute('SELECT raw_text,content_hash FROM cti.raw_documents WHERE id=%s AND run_id=%s AND source_id=1',(did,rid)).fetchone()==(text,sha),'exact raw document retained')
                need(h.S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE document_id=%s AND status='duplicate' AND imported_version_id IS NOT NULL",(did,))==n,'all queue entries duplicate')
                need(h.S(c,'SELECT count(*) FROM cti.object_sources WHERE document_id=%s',(did,))==n,'all new source links')
                need(h.S(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'no outstanding leases')
                events=Counter({(str(a),s,e):k for a,s,e,k in c.execute('SELECT actor,stage,event,count(*) FROM cti.v2_ingest_service_events GROUP BY 1,2,3').fetchall()})
                expected={(USERS['collect'],'collect','queued'):1,(USERS['validate'],'validate','claimed'):n,(USERS['validate'],'validate','validated'):n,(USERS['import'],'import','claimed'):n,(USERS['import'],'import','duplicate'):n}
                need(events==expected,'actual service audit attribution')
                report['audit_events']=sum(events.values()); report['status']='pilot_processed_pending_disable'; save(out,report)
    except BaseException as e:
        report['error_type']=type(e).__name__; report['sqlstate']=getattr(e,'sqlstate',None)
        if type(e) is RuntimeError: report['error']=str(e)
        raise
    finally:
        if enabled:
            try:
                with admin() as c:
                    h.identity(c,DB,PORT,sid)
                    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1 AND enabled')
                    need(h.S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled')==0,'all sources disabled again')
                    report['source_disabled_verified']=True
                    if report['status']=='pilot_processed_pending_disable':
                        h.baseline(c)
                        need(data_fingerprints(c,protected_cols)==protected,'original STIX and private policies unchanged after pilot')
                        need(c.execute('SELECT to_jsonb(s) FROM cti.data_sources s ORDER BY id').fetchall()==before_sources,'source records restored')
                        need(h.schema(c)==before and h.acl_extra(c)==acl and h.role_state(c)==roles,'schema/roles/ACL unchanged')
                        delta={'collection_runs':1,'raw_documents':1,'object_sources':n,'stix_ingestion_items':n,'stix_version_conflicts':0}
                        for t,oldcount in before_counts.items(): need(h.S(c,'SELECT count(*) FROM cti.'+t)==oldcount+delta[t],'expected count '+t)
                        report['status']='local_32_5_network_worker_pilot_verified'
                    else: report['status']='pilot_incomplete_source_disabled_no_rerun'
            except BaseException as e:
                report['status']='manual_recovery_required'; print('STOP: verify source 1 disabled; do not rerun.',flush=True)
                report['cleanup_error']=type(e).__name__
        passwords.clear(); save(out,report); print('DURUM:',report['status'],'| REPORT:',out,flush=True)
        print('LIMIT: one HTTPS page, exact duplicates only; no scheduler, incremental cursor, new version automation, production vault, hard-crash cleanup or publication.',flush=True)
    return 0 if report['status']=='local_32_5_network_worker_pilot_verified' else 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if type(e) is RuntimeError else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)
