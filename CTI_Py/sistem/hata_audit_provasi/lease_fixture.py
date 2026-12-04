"""Lease and page finalization fixtures, disposable cluster only."""
import copy, json, time, uuid
from concurrent.futures import ThreadPoolExecutor
from psycopg.types.json import Jsonb
from cti_31_2_prova import as_role, denied, need, S
from validator_fixture import validate, ROLE as VAL, LIST as OLDV, SUB as OLDS
from importer_fixture import ROLE as IMP, CALL as OLDI, LIST as OLDIL, COLLECT
VC='SELECT cti.v2_claim_validation(%s,%s)'
VF='SELECT cti.v2_finish_validation(%s,%s,%s,%s,%s)'
IC='SELECT cti.v2_claim_import(%s,%s)'
IF='SELECT cti.v2_finish_import(%s,%s)'
COL='cti_ingest_service'

def test_leases(c,clone,db,env):
    # Previous test fixtures are no longer needed; do not let their deliberately
    # stranded rows interfere with this new set. Isolated cluster only.
    c.execute("UPDATE cti.stix_ingestion_items SET status='failed',processed_at=greatest(clock_timestamp(),received_at) WHERE status IN ('queued','validated')")
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    def fresh():
        p=copy.deepcopy(next(o for o in env['objects'] if 'name' in o and 'modified' in o))
        p['id']=p['type']+'--'+str(uuid.uuid4())
        ok,issues=validate(p); need(ok and not issues,'fresh STIX fixture valid'); return p
    def collect(objs):
        raw=json.dumps({'objects':objs,'more':False}); q=as_role(c,COL,COLLECT,(raw,)); need(q['status']=='queued','new page queued'); return q,raw
    def state(q):
        return c.execute('SELECT status,processed_count,finished_at IS NOT NULL FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()
    def va(q,valid=True,issues=None): return (q['item_id'],q['token'],Jsonb(q['payload']),valid,Jsonb([] if issues is None else issues))
    def ia(q): return (q['item_id'],q['token'])
    p=fresh(); q,raw=collect([p,{}]); need(state(q)==('pending',0,False),'page initially pending')
    for role,call in ((VAL,VC),(IMP,IC)):
        for args in ((0,30),(101,30),(1,4),(1,301),(1,None)):
            denied(c,role,call,args,'invalid claim bounds','22023')
    for role,call,args in ((VAL,OLDV,(1,)),(VAL,OLDS,(1,Jsonb(p),True,Jsonb([]))),(IMP,OLDIL,(1,)),(IMP,OLDI,(1,)),(COL,VC,(1,30)),(IMP,VC,(1,30)),(VAL,IC,(1,30)),(VAL,'SELECT * FROM cti.v2_ingest_work_leases',()),(IMP,'SELECT * FROM cti.v2_ingest_work_leases',()),(IMP,'SELECT cti.v2_finalize_ingest_page(1)',())):
        denied(c,role,call,args,'old or cross-service path denied')
    # Actual concurrent claim: worker 2 waits for worker 1 commit then sees the reservation.
    with clone(db) as other, clone(db) as observer, ThreadPoolExecutor(max_workers=1) as pool:
        pid=S(other,'SELECT pg_backend_pid()'); blocker=S(c,'SELECT pg_backend_pid()')
        with c.transaction():
            first=as_role(c,VAL,VC,(1,5))[0]
            future=pool.submit(as_role,other,VAL,VC,(1,60))
            until=time.monotonic()+3
            while time.monotonic()<until:
                if blocker in S(observer,'SELECT pg_blocking_pids(%s)',(pid,)): break
                if future.done(): raise RuntimeError('claim did not wait')
                time.sleep(.025)
            else: raise RuntimeError('claim blocking not observed')
            need(not future.done(),'concurrent claim serialized')
        second=future.result(timeout=15)[0]
        need(first['item_id']!=second['item_id'] and first['payload']==p and second['payload']=={},'workers get distinct items')
        need(as_role(other,VAL,VC,(100,60))==[],'active reservations not returned')
    denied(c,VAL,VF,(first['item_id'],str(uuid.uuid4()),Jsonb(p),True,Jsonb([])),'wrong token denied')
    # Actual timeout, not a synthetic expired timestamp.
    time.sleep(5.2)
    denied(c,VAL,VF,va(first),'expired validator token denied')
    replacement=as_role(c,VAL,VC,(1,60))[0]
    need(replacement['item_id']==first['item_id'] and replacement['token']!=first['token'],'expired item reclaimed with new token')
    denied(c,VAL,VF,va(first),'stale validator token denied after reclaim')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    need(as_role(c,VAL,VC,(10,60))==[],'disabled claim empty')
    denied(c,VAL,VF,va(replacement),'disabled finish denied')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    need(as_role(c,VAL,VF,va(replacement))['status']=='validated','valid result accepted')
    need(state(q)==('pending',0,False),'validated item not terminal')
    ok,issues=validate({}); need(not ok and bool(issues),'invalid fixture rejected by STIX validator')
    need(as_role(c,VAL,VF,va(second,ok,issues))['status']=='rejected','invalid terminal result')
    need(state(q)==('pending',1,False),'one of two items terminal')
    # Import lease expiry + rollback/replay.
    firsti=as_role(c,IMP,IC,(1,5))[0]; need(firsti['item_id']==first['item_id'],'validated item claim')
    need(as_role(c,IMP,IC,(100,60))==[],'import lease exclusive')
    time.sleep(5.2)
    denied(c,IMP,IF,ia(firsti),'expired importer token denied')
    secondi=as_role(c,IMP,IC,(1,60))[0]; need(secondi['item_id']==firsti['item_id'] and secondi['token']!=firsti['token'],'import lease reclaimed')
    denied(c,IMP,IF,ia(firsti),'stale importer token denied')
    class Rollback(Exception): pass
    try:
        with c.transaction():
            need(as_role(c,IMP,IF,ia(secondi))=={'status':'imported'},'import within rollback fixture')
            need(state(q)==('partial',2,True),'finalization inside transaction')
            raise Rollback()
    except Rollback: pass
    need(state(q)==('pending',1,False) and S(c,'SELECT count(*) FROM cti.stix_object_versions WHERE stix_id=%s',(p['id'],))==0,'rollback preserves lease and page status')
    need(as_role(c,IMP,IF,ia(secondi))=={'status':'imported'},'retry after rollback imports')
    need(state(q)==('partial',2,True),'mixed page finalized partial')
    denied(c,IMP,IF,ia(secondi),'finished token cannot replay')
    need(as_role(c,COL,COLLECT,(raw,))['status']=='already_queued','closed page replay deduplicated')
    # Completely successful page (distinct raw text, same payload) -> duplicate.
    d,draw=collect([p]); w=as_role(c,VAL,VC,(1,60))[0]
    need(as_role(c,VAL,VF,va(w))['status']=='validated','duplicate candidate validated')
    w=as_role(c,IMP,IC,(1,60))[0]; need(as_role(c,IMP,IF,ia(w))=={'status':'duplicate'},'duplicate terminal outcome')
    need(state(d)==('completed',1,True),'all successful page completed')
    # Strict warning policy; no validated-but-unimportable row stranded.
    warn,wraw=collect([fresh()]); w=as_role(c,VAL,VC,(1,60))[0]
    need(as_role(c,VAL,VF,va(w,True,[{'severity':'warning','message':'synthetic warning fixture'}]))['status']=='rejected','warning-only candidate held as rejected')
    need(state(warn)==('failed',1,True),'all rejected page failed')
    need(as_role(c,VAL,VC,(100,60))==[] and as_role(c,IMP,IC,(100,60))==[],'no remaining eligible lease work')
    need(S(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'all completed leases removed')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions WHERE stix_id=%s',(p['id'],))==1,'exactly one version after retry and duplicate')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0 and S(c,'SELECT count(*) FROM cti.organization_object_grants')==0,'no publication or grant')
    for role,n in ((COL,1),(VAL,2),(IMP,2)):
        need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(role,))==n,role+' exact RPC count')
        need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))",(role,role))==0,role+' no direct table access')
    need(S(c,"SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='cti.v2_ingest_work_leases'::regclass"),'lease FORCE RLS')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
