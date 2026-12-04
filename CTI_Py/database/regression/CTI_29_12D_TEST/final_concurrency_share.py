import concurrent.futures, time, uuid
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from cti_v2_concurrency_test import DB, scalar

def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    passes=0; findings=[]
    def check(label,actual,expected):
        nonlocal passes
        if actual==expected: passes+=1; print('OK:',label)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual)
    def actor(role):
        x=connect(DB)
        x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        return x
    approve='SELECT cti.v2_approve_taxii_release(%s,%s,%s,%s,%s,%s)'
    revoke='SELECT cti.v2_revoke_org_grant(%s,%s,%s)'
    def ap(v,rid): return (col,v,b,datetime.now(timezone.utc)+timedelta(days=1),'Synthetic review',rid)
    def rv(v,rid): return (v,b,rid)
    def candidate(v): return scalar(c,'SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,v,b))
    def audits(rid): return scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(rid,))
    def run_second(x,q,args):
        try:
            x.execute('BEGIN'); x.execute(q,args); x.execute('COMMIT'); return 'COMMIT'
        except psycopg.Error as e:
            x.execute('ROLLBACK'); return e.sqlstate
    def race(v,first_approve):
        rid1,rid2=uuid.uuid4(),uuid.uuid4()
        q1,args1,q2,args2=(approve,ap(v,rid1),revoke,rv(v,rid2)) if first_approve else (revoke,rv(v,rid1),approve,ap(v,rid2))
        with actor(ar) as x,actor(ar2) as y,concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            xpid,ypid=x.info.backend_pid,y.info.backend_pid
            x.execute('BEGIN'); x.execute(q1,args1)
            fut=pool.submit(run_second,y,q2,args2)
            blocked=False
            try:
                until=time.monotonic()+5
                while time.monotonic()<until and not fut.done():
                    if scalar(c,'SELECT %s=ANY(pg_blocking_pids(%s))',(xpid,ypid)):
                        blocked=True; break
                    time.sleep(.05)
            finally: x.execute('COMMIT')
            result=fut.result(timeout=20)
        prefix='onay once' if first_approve else 'iptal once'
        check(prefix+' ikinci baglanti kilit bekledi',blocked,True)
        check(prefix+' ikinci islem sonucu',result,'COMMIT' if first_approve else '42501')
        check(prefix+' son TAXII aday',candidate(v),False)
        check(prefix+' ilk audit',audits(rid1),1)
        check(prefix+' ikinci audit',audits(rid2),1 if first_approve else 0)
    race(vs[0],False); race(vs[1],True)
    def read(x,v):
        return (scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    for v,isolation in zip(vs[2:],('READ COMMITTED','REPEATABLE READ')):
        with actor(br) as reader,actor(ar) as writer:
            reader.execute('BEGIN ISOLATION LEVEL '+isolation)
            check(isolation+' ilk erisim',read(reader,v),(True,True,True) if isolation=='READ COMMITTED' else (False,False,False))
            writer.execute(revoke,rv(v,uuid.uuid4()))
            after=read(reader,v)
            if isolation=='READ COMMITTED': check(isolation+' commit sonrasi erisim',after,(False,False,False))
            else:
                check('REPEATABLE READ old snapshot denied',after,(False,False,False))
            reader.execute('COMMIT')
            check(isolation+' yeni transaction erisim',read(reader,v),(False,False,False))
    print('29.7B2A:',passes,'kontrol gecti;',len(findings),'bulgu/sinir.')
    for f in findings: print('-',f)
    return findings

