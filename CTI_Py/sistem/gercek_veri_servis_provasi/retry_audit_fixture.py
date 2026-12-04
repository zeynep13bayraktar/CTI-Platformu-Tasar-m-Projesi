"""Disposable-only tests of bounded expiry retries, renewal and committed audit."""
import copy,json,uuid
from datetime import datetime
from psycopg.types.json import Jsonb
from cti_31_2_prova import as_role,denied,need,S
from validator_fixture import validate
from lease_fixture import VC,VF,IC,IF,COL,VAL,IMP
from importer_fixture import COLLECT
VR='SELECT cti.v2_renew_validation(%s,%s,%s)'
IR='SELECT cti.v2_renew_import(%s,%s,%s)'
T='cti.v2_ingest_service_events'
L='cti.v2_ingest_work_leases'

def test_retry_audit(c,env):
    need(S(c,'SELECT count(*) FROM '+L)==0,'no prior leases')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    def collect():
        p=copy.deepcopy(next(o for o in env['objects'] if 'name' in o and 'modified' in o))
        p['id']=p['type']+'--'+str(uuid.uuid4()); ok,issues=validate(p)
        need(ok and not issues,'fresh fixture valid')
        raw=json.dumps({'objects':[p],'more':False}); q=as_role(c,COL,COLLECT,(raw,)); need(q['status']=='queued','page queued with audit')
        return p,q,raw
    def state(q): return c.execute('SELECT status,processed_count,finished_at IS NOT NULL FROM cti.collection_runs WHERE id=%s',(q['run_id'],)).fetchone()
    def va(w): return (w['item_id'],w['token'],Jsonb(w['payload']),True,Jsonb([]))
    def ia(w): return (w['item_id'],w['token'])
    def count(): return S(c,'SELECT count(*) FROM '+T)
    def events(w,stage): return c.execute('SELECT event,claim_count,actor::text FROM '+T+' WHERE item_id=%s AND stage=%s ORDER BY occurred_at,event_id',(w['item_id'],stage)).fetchall()
    def expire(w,stage):
        # Synthetic expiry for fast deterministic retry fixtures. Actual expiry was tested in 31.6.
        c.execute('UPDATE '+L+" SET expires_at=clock_timestamp()-interval '1 second' WHERE item_id=%s AND stage=%s",(w['item_id'],stage))
    p,q,raw=collect(); need(as_role(c,COL,COLLECT,(raw,))['status']=='already_queued','collector replay logged')
    need(c.execute('SELECT event,actor::text FROM '+T+' WHERE document_id=%s ORDER BY occurred_at,event_id',(q['document_id'],)).fetchall()==[('queued',COL),('already_queued',COL)],'collector audit exact')
    w=as_role(c,VAL,VC,(1,5))[0]; old=datetime.fromisoformat(w['expires_at'])
    n=count(); denied(c,VAL,VR,(w['item_id'],str(uuid.uuid4()),60),'wrong renewal token'); need(count()==n,'denial no committed audit')
    exp=as_role(c,VAL,VR,(*ia(w),60)); need(exp>old,'validation lease extended')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1'); denied(c,VAL,VR,(*ia(w),60),'disabled renewal denied'); c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    need(as_role(c,VAL,VF,va(w))['status']=='validated','renewed validation finishes')
    need(events(w,'validate')==[('claimed',1,VAL),('renewed',1,VAL),('validated',1,VAL)],'validation audit exact')
    i=as_role(c,IMP,IC,(1,5))[0]; exp=as_role(c,IMP,IR,(*ia(i),60)); need(exp>datetime.fromisoformat(i['expires_at']),'import lease extended')
    n=count()
    class Undo(Exception): pass
    try:
        with c.transaction():
            need(as_role(c,IMP,IF,ia(i))['status']=='imported','rollback import fixture'); raise Undo()
    except Undo: pass
    need(count()==n and state(q)==('pending',0,False),'rollback removes audit and import')
    need(as_role(c,IMP,IF,ia(i))['status']=='imported' and state(q)==('completed',1,True),'renewed import finishes')
    need(events(i,'import')==[('claimed',1,IMP),('renewed',1,IMP),('imported',1,IMP)],'import audit exact')
    for stage,role,claim,renew in [('validate',VAL,VC,VR),('import',IMP,IC,IR)]:
        p,q,raw=collect()
        if stage=='import':
            a=as_role(c,VAL,VC,(1,60))[0]; need(as_role(c,VAL,VF,va(a))['status']=='validated','import exhaustion fixture validated')
        a=as_role(c,role,claim,(1,60))[0]; item=a['item_id']
        for attempt in (1,2,3):
            need(S(c,'SELECT claim_count FROM '+L+' WHERE item_id=%s AND stage=%s',(item,stage))==attempt,'claim counter '+str(attempt))
            expire(a,stage); denied(c,role,renew,(*ia(a),60),'expired renewal denied')
            if attempt<3:
                b=as_role(c,role,claim,(1,60))[0]; need(b['item_id']==item and b['token']!=a['token'],'fresh reclaim token'); a=b
        need(as_role(c,role,claim,(1,60))==[],'third expiry exhausts rather than reclaim')
        need(S(c,'SELECT status FROM cti.stix_ingestion_items WHERE id=%s',(item,))=='failed' and state(q)==('failed',1,True),'exhausted item and run failed')
        need(events(a,stage)==[('claimed',1,role),('reclaimed',2,role),('reclaimed',3,role),('exhausted',3,role)],'exhaustion audit exact')
        need(S(c,'SELECT count(*) FROM cti.stix_object_versions WHERE stix_id=%s',(p['id'],))==0,'exhausted work never imported')
    # Remaining items continue after exhaustion.
    p,q,raw=collect(); w=as_role(c,VAL,VC,(1,60))[0]; need(as_role(c,VAL,VF,va(w))['status']=='validated','later work validates'); w=as_role(c,IMP,IC,(1,60))[0]; need(as_role(c,IMP,IF,ia(w))['status']=='imported','later work imports')
    need(state(q)==('completed',1,True),'later page completed')
    for role,n in [(COL,1),(VAL,3),(IMP,3)]:
        denied(c,role,'SELECT * FROM '+T,(),'event read denied')
        denied(c,role,'DELETE FROM '+T+' RETURNING event_id',(),'event delete denied')
        denied(c,role,"INSERT INTO "+T+"(stage,event,document_id) VALUES('collect','queued',1) RETURNING event_id",(),'event insert denied')
        need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(role,))==n,role+' exact RPC count')
        need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(%s,r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))",(role,role))==0,role+' no direct ACL')
    for cmd in ['UPDATE '+T+" SET event='queued'",'DELETE FROM '+T,'TRUNCATE '+T]:
        denied(c,'postgres',cmd+' RETURNING event_id' if not cmd.startswith('TRUNCATE') else cmd,(),'journal mutation blocked')
    need(S(c,"SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='cti.v2_ingest_service_events'::regclass"),'event FORCE RLS')
    need(S(c,'SELECT count(*) FROM '+L)==0,'no stranded test leases')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no publication')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
