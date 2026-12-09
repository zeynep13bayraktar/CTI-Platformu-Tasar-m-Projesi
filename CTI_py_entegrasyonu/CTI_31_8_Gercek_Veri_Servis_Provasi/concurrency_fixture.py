"""Two-session deterministic race tests on disposable PostgreSQL only."""
import copy, json, time, uuid
from concurrent.futures import ThreadPoolExecutor
from psycopg.types.json import Jsonb
import psycopg
from cti_31_2_prova import as_role, denied, need, S
from validator_fixture import validate, ROLE as VAL, SUB, LIST as VLIST
from importer_fixture import ROLE as IMP, CALL, LIST, COLLECT
COL='cti_ingest_service'

def invoke(c,role,q,args):
    try:
        return ('ok',as_role(c,role,q,args) if role else c.execute(q,args).rowcount)
    except psycopg.Error as e:
        return ('error',e.sqlstate)

def test_concurrency(c,clone,db,env):
    # c is the first connection, observer uses a third; all verified disposable identities.
    with clone(db) as other, clone(db) as observer, ThreadPoolExecutor(max_workers=1) as pool:
        pid=S(other,'SELECT pg_backend_pid()'); blocker=S(c,'SELECT pg_backend_pid()')
        def race(first,role,q,args,label,rollback=False):
            f=None
            class RollbackFixture(Exception): pass
            try:
                with c.transaction():
                    a=first()
                    f=pool.submit(invoke,other,role,q,args)
                    deadline=time.monotonic()+5
                    while time.monotonic()<deadline:
                        if blocker in S(observer,'SELECT pg_blocking_pids(%s)',(pid,)):
                            break
                        if f.done(): raise RuntimeError('unexpected nonblocking outcome: '+label)
                        time.sleep(.025)
                    else: raise RuntimeError('expected blocking not observed: '+label)
                    need(not f.done(),label+' blocked by open transaction')
                    if rollback: raise RollbackFixture()
            except RollbackFixture: pass
            # First transaction is now released, including on rollback.
            b=f.result(timeout=20)
            return a,b
        def change(enabled):
            c.execute('UPDATE cti.data_sources SET enabled=%s WHERE id=1',(enabled,))
        def fresh():
            p=copy.deepcopy(next(o for o in env['objects'] if 'name' in o and 'modified' in o))
            p['id']=p['type']+'--'+str(uuid.uuid4())
            ok,issues=validate(p); need(ok and not issues,'fresh race fixture validated')
            return p,json.dumps({'objects':[p],'more':False})
        def item_of(result):
            return S(c,'SELECT id FROM cti.stix_ingestion_items WHERE document_id=%s',(result['document_id'],))
        change(True)
        p,raw=fresh()
        a,b=race(lambda:as_role(c,COL,COLLECT,(raw,)),COL,COLLECT,(raw,),'concurrent same page')
        need(a['status']=='queued' and b[0]=='ok' and b[1]['status']=='already_queued' and a['document_id']==b[1]['document_id'] and a['run_id']==b[1]['run_id'],'one page / one run on concurrent replay')
        item=item_of(a); args=(item,Jsonb(p),True,Jsonb([]))
        a,b=race(lambda:as_role(c,VAL,SUB,args),VAL,SUB,args,'concurrent validation')
        need(a['status']=='validated' and b==('error','42501'),'exactly one validation transition')
        a,b=race(lambda:as_role(c,IMP,CALL,(item,)),IMP,CALL,(item,),'concurrent import')
        need(a=={'status':'imported'} and b==('error','42501'),'exactly one import transition')
        need(S(c,'SELECT count(*) FROM cti.stix_object_versions WHERE stix_id=%s',(p['id'],))==1,'one stored version')
        # Prepare fresh eligible work before attempting a concurrent disable.
        p,raw=fresh(); q=as_role(c,COL,COLLECT,(raw,)); item=item_of(q); args=(item,Jsonb(p),True,Jsonb([]))
        _,b=race(lambda:change(False),VAL,SUB,args,'disable wins over validator')
        need(b==('error','42501') and S(c,'SELECT status FROM cti.stix_ingestion_items WHERE id=%s',(item,))=='queued','disabled validation leaves item queued')
        change(True); as_role(c,VAL,SUB,args)
        _,b=race(lambda:change(False),IMP,CALL,(item,),'disable wins over importer')
        need(b==('error','42501') and S(c,'SELECT status FROM cti.stix_ingestion_items WHERE id=%s',(item,))=='validated','disabled import leaves item validated')
        change(True)
        p2,raw2=fresh()
        _,b=race(lambda:change(False),COL,COLLECT,(raw2,),'disable wins over collector')
        need(b==('error','42501'),'disabled collector denied after commit')
        change(True)
        # Rollback does not strand the advisory lock or incorrectly disable source.
        _,b=race(lambda:change(False),COL,COLLECT,(raw2,),'rolled back disable',rollback=True)
        need(b[0]=='ok' and b[1]['status']=='queued','collector resumes after disable rollback')
        item2=item_of(b[1]); args2=(item2,Jsonb(p2),True,Jsonb([]))
        # Worker wins, admin waits; no new writes after disable returns.
        a,b=race(lambda:as_role(c,VAL,SUB,args2),None,'UPDATE cti.data_sources SET enabled=false WHERE id=1',(),'validator wins before disable')
        need(a['status']=='validated' and b==('ok',1) and as_role(c,IMP,LIST,(100,))==[],'validation completed before source closed; importer hidden')
        change(True)
        a,b=race(lambda:as_role(c,IMP,CALL,(item2,)),None,'UPDATE cti.data_sources SET enabled=false WHERE id=1',(),'import wins before disable')
        need(a=={'status':'imported'} and b==('ok',1),'import completed before source closed')
        change(True)
        p3,raw3=fresh()
        a,b=race(lambda:as_role(c,COL,COLLECT,(raw3,)),None,'UPDATE cti.data_sources SET enabled=false WHERE id=1',(),'collector wins before disable')
        need(a['status']=='queued' and b==('ok',1) and as_role(c,VAL,VLIST,(100,))==[],'collection committed before disable; validator hidden')
        change(True)
        p4,raw4=fresh()
        _,b=race(lambda:c.execute('UPDATE cti.organizations SET is_active=false WHERE id=1'),COL,COLLECT,(raw4,),'organization deactivation wins')
        need(b==('error','42501'),'inactive owner denied after commit')
        c.execute('UPDATE cti.organizations SET is_active=true WHERE id=1'); change(False)
        need(as_role(c,VAL,VLIST,(100,))==[] and as_role(c,IMP,LIST,(100,))==[],'final disabled source hides both queues')
        need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0 and S(c,'SELECT count(*) FROM cti.organization_object_grants')==0 and S(c,'SELECT count(*) FROM cti.taxii_release_decisions')==0,'no publication or grants')
        for r,n in ((COL,1),(VAL,2),(IMP,2)):
            need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(%s,p.oid,'EXECUTE')",(r,))==n,r+' RPC count unchanged')
