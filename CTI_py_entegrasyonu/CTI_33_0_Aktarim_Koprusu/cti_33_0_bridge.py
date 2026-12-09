"""Read-only handoff inspection; optional supervised one-page private apply.
No scheduler changes, no cursor advancement, no production vault claim.
"""
import argparse, json, os, sqlite3, sys, subprocess, shutil, hashlib
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone
from collections import Counter
import cti_32_6_incremental as inc
import cti_32_9_vault as vault
from rate_control import exclusive
BASE=Path(__file__).resolve().parent
ROOT=BASE.parent
STAGING=ROOT/'CTI_32_7_Otomatik_Kontrol'/'state'
OUT=BASE/'state'
INSTALL=ROOT/'CTI_32_4_Servis_Hesap_Kurulumu'
PRIOR=INSTALL/'reports'/'20261203_141802'/'report.json'
PILOT=ROOT/'CTI_32_5_Gercek_Worker_Dongusu'/'reports'/'20261203_142516'/'report.json'
DB=vault.DB

def need(ok,msg):
    if not ok: raise RuntimeError(msg)

def digest(b): return hashlib.sha256(b).hexdigest()
def read(p): return json.loads(p.read_text(encoding='utf-8'))
def write(p,o):
    t=p.with_suffix('.tmp'); t.write_text(json.dumps(o,indent=2),encoding='utf-8'); t.replace(p)
def stamp(): return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')

def inspect(state, receipts):
    scans=sorted(state.glob('scan_*.sqlite3')); need(scans,'no_scan_evidence')
    pages={}; partial=0; invalid=0; total=0; windows=0
    for path in scans:
        need(path.is_file() and not path.is_symlink(),'unexpected_scan_file')
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=10)) as c:
            inc.verify(c)
            need(c.execute('SELECT start,endpoint FROM window').fetchone()==(inc.START,inc.URL),'scan_config_mismatch')
            complete=c.execute('SELECT complete FROM window').fetchone()[0]
            windows+=1; partial+=not complete
            for n,raw,sha,count in c.execute('SELECT n,raw,sha,count FROM pages ORDER BY n'):
                total+=count
                if not count: continue
                objs,_=inc.t.parse(raw)
                bad=any(c.execute('SELECT valid,issues FROM checks WHERE sha=?',(inc.t.sha(inc.t.canon(o)),)).fetchone()!=(1,'[]') for o in objs)
                if bad: invalid+=1; continue
                # A partial scan is never applied. Preserve earlier completed windows.
                if not complete: continue
                if sha in receipts:
                    r=receipts[sha]; need(r.get('sha256')==sha and r.get('count')==count and r.get('status')=='page_verified_private','receipt_mismatch'); continue
                if sha not in pages: pages[sha]=(path.name,n,raw,count)
    return {'windows':windows,'partial_windows':partial,'received_occurrences':total,'review_pages':invalid,'ready_pages':len(pages),'receipts':len(receipts)},pages

def worker(stage,**extra):
    # One credential per child via stdin; no administrator password or PG env.
    cfg={'user':vault.USERS[stage],'database':DB,'port':5432,'password':vault.load_password(stage),**extra}
    env={k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
    p=subprocess.run([sys.executable,str(BASE/'cti_worker_live.py'),stage,'--limit','100'],input=json.dumps(cfg),encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=900)
    cfg.clear(); r=json.loads(p.stdout); need(p.returncode==0 and isinstance(r,dict),'worker_failed_'+stage)
    print('WORKER:',stage,json.dumps(r),flush=True); return r

def apply_one(sha, entry, receipts, report, out):
    # Intentionally supervised. Readback and lifecycle control need admin until
    # a separate narrow readback/control RPC has been designed and tested.
    sys.path.insert(0,str(INSTALL))
    import cti_32_4_devam as h
    from cti_31_8_prova import h as pg
    from psycopg.types.json import Jsonb
    name,n,raw,count=entry; text=raw.decode('utf-8'); objs,_=inc.t.parse(raw)
    need(len({(o.get('id'),inc.t.version_key(o)) for o in objs})==count,'duplicate_identity_in_page')
    # Revalidate evidence rather than trusting the stored validation flags alone.
    for o in objs:
        ok,issues=inc.validate(o); need(ok and not issues,'fresh_validation_review')
    prior=read(PRIOR)
    pw=h.hidden('PostgreSQL sifresi (postgres, denetimli aktarim): ')
    def admin(): return h.connect(DB,'postgres',pw,options='-c statement_timeout=120000 -c lock_timeout=10000')
    def scalar(c,q,a=()): return c.execute(q,a).fetchone()[0]
    def guard(c):
        h.identity(c,DB,5432,sid); h.quiet(c)
        need(scalar(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==54,'schema_count_changed')
        need(c.execute('SELECT id,source_type,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()==[(1,'taxii',1,False,False),(2,'stix_bundle',1,False,False),(3,'stix_bundle',1,False,False),(4,'stix_bundle',1,False,False)],'source_inventory_changed')
        need(scalar(c,'SELECT base_url FROM cti.data_sources WHERE id=1')==inc.t.API,'source_url_changed')
        need(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'owner_changed')
        need(scalar(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status IN ('queued','validated')")==0,'pending_queue_requires_review')
        need(scalar(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'leases_require_review')
        for table in ('users','v2_db_actor_bindings','v2_org_user_roles','user_roles','v2_common_source_reviews','v2_common_intel_approvals','organization_object_grants','taxii_release_decisions','v2_authority_custodians','v2_operator_authorizations'):
            need(scalar(c,'SELECT count(*) FROM cti.'+table)==0,'governance_changed_'+table)
        need(scalar(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id<>1 OR visibility<>'private' OR redistribution_allowed OR embargo_until IS NOT NULL")==0,'nonprivate_policy')
        need(c.execute('SELECT v.version_id FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id) WHERE p.version_id IS NULL ORDER BY 1').fetchall()==[(4,),(5,),(6,)],'orphan_inventory_changed')
        roles,_=h.role_state(c); old=[x for x in roles if x[0] not in h.ACCOUNTS]; need(len(old)==26 and not any(any(x[2:]) for x in old),'old_roles_changed'); h.verify_roles(c,old)
        need(scalar(c,'SHOW hba_file')==prior['hba_path'] and digest(h.raw_hba(c,prior['hba_path']))==prior['candidate_hba_sha256'],'hba_changed')
        h.hba_rows(c)
    def preflight(c):
        counts=Counter()
        for o in objs:
            rows=c.execute('SELECT v.version_id,v.payload,p.owner_organization_id,p.visibility,p.redistribution_allowed,v.payload=%s FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id) WHERE v.stix_id=%s',(Jsonb(o),o['id'])).fetchall()
            k=inc.classification(o,rows,True,[]); need(k in ('new_id','other_version_same_id','exact_existing_private'),'ownership_or_conflict_review'); counts[k]+=1
        return dict(counts)
    def verify_page(c,did,rid):
        need(c.execute('SELECT raw_text,content_hash FROM cti.raw_documents WHERE id=%s AND run_id=%s AND source_id=1',(did,rid)).fetchone()==(text,sha),'raw_document_mismatch')
        need(c.execute('SELECT status,fetched_count,processed_count,finished_at IS NOT NULL FROM cti.collection_runs WHERE id=%s AND source_id=1',(rid,)).fetchone()==('completed',count,count,True),'run_not_complete')
        items=c.execute('''SELECT i.item_index,i.status,v.payload,p.owner_organization_id,p.visibility,p.redistribution_allowed,
         EXISTS(SELECT 1 FROM cti.object_sources s WHERE s.document_id=i.document_id AND s.version_id=v.version_id)
         FROM cti.stix_ingestion_items i LEFT JOIN cti.stix_object_versions v ON v.version_id=i.imported_version_id LEFT JOIN cti.object_access_policies p ON p.version_id=v.version_id WHERE i.document_id=%s ORDER BY i.item_index''',(did,)).fetchall()
        need(len(items)==count,'item_count_mismatch')
        for idx,row in enumerate(items): need(row[0]==idx and row[1] in ('imported','duplicate') and row[2]==objs[idx] and row[3:]==(1,'private',False,True),'item_not_exact_private')
        return dict(Counter(row[1] for row in items))
    active=False
    with admin() as c:
        sid=scalar(c,'SELECT system_identifier FROM pg_control_system()'); guard(c)
        before=preflight(c); print('PREFLIGHT:',json.dumps(before),flush=True)
        old=c.execute('SELECT id,run_id FROM cti.raw_documents WHERE source_id=1 AND external_key=%s',('v2.taxii.page.sha256:'+sha,)).fetchall()
        need(len(old)<=1,'ambiguous_document')
        if old:
            did,rid=old[0]; result=verify_page(c,did,rid)
            return {'status':'page_verified_private','sha256':sha,'count':count,'document_id':did,'run_id':rid,'results':result,'existing':True}
        before_schema=h.schema(c); before_roles=h.role_state(c); before_acl=h.acl_extra(c)
    print('Only one page; new private versions may be added. Source 1 temporarily enabled. A hard kill may leave it enabled.',flush=True)
    need(input('Onay icin ELS 33.0 AKTAR yaz: ').strip()=='ELS 33.0 AKTAR','approval_required')
    # Keep a database-only backup before write, exact snapshot.
    with admin() as c,c.transaction():
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); guard(c)
        need(shutil.disk_usage(out).free>=2*1024**3,'backup_disk_space'); bins=pg.binaries(); need(' 18.' in pg.command([bins['pg_dump'],'--version']),'pg18_tools')
        snap=scalar(c,'SELECT pg_export_snapshot()'); dump=out/'before_apply.backup'
        pg.command([bins['pg_dump'],'-h','127.0.0.1','-p',5432,'-U','postgres','-d',DB,'--no-password','-Fc','--snapshot='+snap,'-f',dump],pw,timeout=300)
        need(dump.stat().st_size>0,'backup_empty'); pg.command([bins['pg_restore'],'--list',dump],timeout=120)
    with dump.open('rb') as f: report['backup_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
    report.update(status='activation_pending',sha256=sha,source_activation_attempted=True); write(out/'report.json',report)
    try:
        with admin() as c:
            guard(c); need(preflight(c)==before and h.schema(c)==before_schema and h.role_state(c)==before_roles and h.acl_extra(c)==before_acl,'preflight_changed')
            active=True
            with c.transaction():
                c.execute('SELECT pg_advisory_xact_lock(3102,1)'); h.quiet(c)
                need(c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1 AND NOT enabled AND NOT redistribution_allowed RETURNING id').fetchall()==[(1,)],'activation_failed')
            q=worker('collect',raw=text,sha256=sha); need(q['count']==count and q['status']=='queued','queue_mismatch')
            did,rid=q['document_id'],q['run_id']; report.update(document_id=did,run_id=rid); write(out/'report.json',report)
            v=worker('validate'); need(v['counts']=={'validated':count},'validation_not_complete')
            i=worker('import'); need(sum(i['counts'].values())==count and set(i['counts'])<= {'imported','duplicate'},'import_not_complete')
            result=verify_page(c,did,rid)
    finally:
        if active:
            with admin() as c:
                h.identity(c,DB,5432,sid)
                c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1 AND enabled')
                need(scalar(c,'SELECT count(*) FROM cti.data_sources WHERE enabled')==0,'source_disable_failed')
                report['source_disabled_verified']=True; write(out/'report.json',report)
    with admin() as c:
        guard(c); need(h.schema(c)==before_schema and h.role_state(c)==before_roles and h.acl_extra(c)==before_acl,'post_schema_changed'); result=verify_page(c,did,rid)
    return {'status':'page_verified_private','sha256':sha,'count':count,'document_id':did,'run_id':rid,'results':result,'existing':False}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--apply',action='store_true'); a=p.parse_args()
    print('CTI 33.0 | STAGING HANDOFF | SUPERVISED PRIVATE APPLY ONLY',flush=True)
    need(read(PRIOR).get('status')=='local_32_4_service_logins_verified','32_4_report_required')
    need(read(PILOT).get('status')=='local_32_5_network_worker_pilot_verified','32_5_report_required')
    OUT.mkdir(exist_ok=True)
    with exclusive(inc.SPOOL/'mitre_rate.lock'):
        need(not (OUT/'recovery_required.json').exists(),'previous_apply_requires_manual_review')
        receipts_path=OUT/'receipts.json'; receipts=read(receipts_path) if receipts_path.exists() else {}
        report,pages=inspect(STAGING,receipts); report.update(applied_watermark=None,publication_allowed=False,source_activation_attempted=False)
        vault.verify_all()
        if not pages:
            report['status']='bridge_review_required' if report['review_pages'] or report['partial_windows'] else 'bridge_no_pending_pages_verified'
        elif not a.apply: report['status']='bridge_pages_ready_for_supervised_apply'
        else:
            sha,entry=next(iter(pages.items())); out=OUT/('apply_'+stamp()); out.mkdir()
            marker=OUT/'recovery_required.json'; write(marker,{'sha256':sha,'report':str(out/'report.json')}); write(out/'report.json',report)
            try:
                r=apply_one(sha,entry,receipts,report,out); receipts[sha]=r; write(receipts_path,receipts)
                report.update(status='bridge_private_page_verified',receipt=r); write(out/'report.json',report); marker.unlink()
            except BaseException:
                report['status']='bridge_apply_stopped_review_required'; write(out/'report.json',report); raise
        write(OUT/'last_run.json',report)
        print('SUMMARY:',json.dumps(report),flush=True); print('DURUM:',report['status'],'| REPORT:',OUT/'last_run.json',flush=True)
        return 0
if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if type(e) is RuntimeError else '', '| if apply attempted, do not rerun before reviewing source state',flush=True); raise SystemExit(1)
