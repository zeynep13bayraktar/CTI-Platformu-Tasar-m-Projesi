"""29.7B2D: synthetic local defensive concurrency tests; reuses isolated cluster harness."""
import concurrent.futures
import time
import uuid
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as harness
from tracked_fixture import assign

DB=harness.DB
scalar=harness.scalar
VIEWER='CTI v2 Viewer'

def additional_fixture(c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    def user(name,home,role):
        uid=scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(home,name+'@example.invalid','test:'+name))
        for org in {home,a}:
            c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
        # Role assignment follows binding creation below.
        r='cti_b2b_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(r)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(r,uid))
        if role: assign(c,uid,a,role)
        return uid,r
    mu,mr=user('membership',a,'CTI v2 Membership Manager')
    iu,ir=user('iam',a,'CTI v2 IAM Manager')
    gu,gr=user('group1',a,'CTI v2 Group Manager')
    gu2,gr2=user('group2',a,'CTI v2 Group Manager')
    tu,tr=user('target1',b,None)
    tu2,tr2=user('target2',b,None)
    vu,vr=user('target3',a,VIEWER)
    wu,wr=user('target4',a,None)
    src=scalar(c,'SELECT id FROM cti.data_sources WHERE owner_organization_id=%s LIMIT 1',(a,))
    linked=scalar(c,'SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s',(vs[0],))
    def report(name):
        sid='report--'+str(uuid.uuid4()); dt='2026-01-01T00:00:00Z'
        payload=dict(type='report',spec_version='2.1',id=sid,name=name,created=dt,modified=dt,published=dt,report_types=['threat-report'],object_refs=[linked])
        c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'report'))
        v=scalar(c,'INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'report',Jsonb(payload),dt,dt))
        c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'private',false)",(v,a))
        doc=scalar(c,'INSERT INTO cti.raw_documents(source_id,raw_text,fetched_at) VALUES(%s,%s,now()) RETURNING id',(src,'Synthetic '+name))
        c.execute('INSERT INTO cti.object_sources(version_id,document_id,extraction_method,extracted_at) VALUES(%s,%s,%s,now())',(v,doc,'test_review'))
        return v
    reports=[report(n) for n in ('publish-first','am-first','am-group','group-role','reverse-am','independent-am','stale-review','cascade-review')]
    groups=[scalar(c,'INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(a,n)) for n in ('B2B AM group','B2B basic group','B2C reverse group','D independent','D stale','D cascade')]
    return a,b,ar,ar2,mr,ir,gr,gr2,tu,tr,tu2,tr2,vu,vr,wu,wr,reports,groups

def tests(connect,c,fx):
    print('=== 29.7B2D: IAM / AM / ORTAK YAYIN ===',flush=True)
    with c.transaction(): f=additional_fixture(c,fx)
    a,b,ar,ar2,mr,ir,gr,gr2,tu,tr,tu2,tr2,vu,vr,wu,wr,rs,gs=f
    passed=0; findings=[]
    def check(label,actual,expected):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def actor(role):
        x=connect(DB)
        x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        return x
    def second(x,q,args):
        try:
            x.execute('BEGIN ISOLATION LEVEL READ COMMITTED'); x.execute(q,args); x.execute('COMMIT'); return 'COMMIT'
        except psycopg.Error as e:
            x.execute('ROLLBACK'); return e.sqlstate
    def race(label,r1,q1,args1,r2,q2,args2,allowed_results,require_wait=True):
        print('SENARYO:',label,flush=True)
        with actor(r1) as x,actor(r2) as y,concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            x.execute('BEGIN ISOLATION LEVEL READ COMMITTED'); x.execute(q1,args1)
            future=pool.submit(second,y,q2,args2); blocked=False
            try:
                end=time.monotonic()+5
                while time.monotonic()<end and not future.done():
                    if scalar(c,'SELECT %s=ANY(pg_blocking_pids(%s))',(x.info.backend_pid,y.info.backend_pid)):
                        blocked=True; break
                    time.sleep(.05)
            finally:
                completed_before_commit=future.done()
                x.execute('COMMIT')
            result=future.result(timeout=20)
        if require_wait is True: check(label+' ikinci islem bekledi',blocked,True)
        elif require_wait is None: check(label+' bagimsiz islem commit oncesi tamamlandi',completed_before_commit,True)
        print('SONUC:',label,result,flush=True)
        check(label+' ikinci islem sonucu',result in allowed_results,True)
        for i,args in enumerate((args1,args2),1):
            n=scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(args[-1],))
            check(label+' audit '+str(i),n,1 if i==1 or result=='COMMIT' else 0)
        return result
    pub='SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)'
    am='SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)'
    member='SELECT cti.v2_manage_secondary_membership(%s,%s,%s,%s,%s,%s)'
    grant='SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)'
    group='SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)'
    def pa(v): return (v,'Synthetic source','Synthetic license','Synthetic marking',uuid.uuid4())
    def aa(v,kind,id,revision=None):
        item={'member_kind':kind,'member_id':id}
        if kind=='group':
            if revision is None:
                with actor(ar) as x: revision=scalar(x,'SELECT cti.v2_get_group_review(%s)',(id,))['group_revision']
            item['group_revision']=revision
        return (v,Jsonb([item]),'Synthetic review',uuid.uuid4())
    def ma(u): return (a,u,'remove',None,'Synthetic removal',uuid.uuid4())
    def ga(u): return (a,u,VIEWER,'Synthetic role',uuid.uuid4())
    def gg(g,action,u=None,r=None): return (a,g,action,u,r,'Synthetic group review',uuid.uuid4())
    def state(v): return c.execute("SELECT visibility, EXISTS(SELECT 1 FROM cti.v2_object_restrictions r WHERE r.version_id=p.version_id AND r.enabled), EXISTS(SELECT 1 FROM cti.v2_common_intel_approvals ca WHERE ca.version_id=p.version_id AND ca.status='approved') FROM cti.object_access_policies p WHERE version_id=%s",(v,)).fetchone()
    def read(role,v):
        with actor(role) as x:
            return (scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    race('ortak yayin once',ar,pub,pa(rs[0]),ar2,am,aa(rs[0],'user',vu),{'42501'})
    check('ortak yayin once tutarli durum',state(rs[0]),('public',False,True))
    race('AM once',ar,am,aa(rs[1],'user',vu),ar2,pub,pa(rs[1]),{'42501'})
    check('AM once tutarli durum',state(rs[1]),('private',True,False))
    race('uyelik iptal once',mr,member,ma(tu),ir,grant,ga(tu),{'42501','23503'})
    race('rol atama once',ir,grant,ga(tu2),mr,member,ma(tu2),{'COMMIT'})
    for u in (tu,tu2):
        for t in ('v2_org_memberships','v2_org_user_roles','v2_group_users','v2_marking_clearances'):
            n=scalar(c,sql.SQL('SELECT count(*) FROM cti.{} WHERE user_id=%s AND organization_id=%s').format(sql.Identifier(t)),(u,a))
            check('iptal sonrasi '+str(u)+' '+t,n,0)
    check('AM grup baslangic erisim',read(vr,rs[2]),(True,True,True))
    # The first operation selects a group while it is empty. A concurrent group
    # edit must not be admitted against the not-yet-committed AM restriction.
    race('AM grup secimi once',ar,am,aa(rs[2],'group',gs[0]),gr,group,gg(gs[0],'add_user',vu),{'42501'})
    check('AM grup beklenmeyen uye yok',scalar(c,'SELECT count(*) FROM cti.v2_group_users WHERE group_id=%s AND user_id=%s',(gs[0],vu)),0)
    check('AM grup rapor erisimi kapali',read(vr,rs[2]),(False,False,False))
    race('temel grup uyeligi once',gr,group,gg(gs[1],'add_user',wu),gr2,group,gg(gs[1],'grant_role',None,VIEWER),{'COMMIT'})
    check('temel grup uye ve rol sonrasi erisim',read(wr,rs[3]),(True,True,True))
    # Reverse ordering: an in-flight group membership change invalidates the
    # current AM review attempt; no AM success audit or partial restriction.
    race('grup degisikligi once AM reddi',gr,group,gg(gs[2],'add_user',vu),ar,am,aa(rs[4],'group',gs[2]),{'42501'},require_wait=False)
    check('ters sirada AM kisitlamasi olusmadi',state(rs[4]),('private',False,False))
    check('ters sirada grup uyeligi tamamlandi',scalar(c,'SELECT count(*) FROM cti.v2_group_users WHERE group_id=%s AND user_id=%s',(gs[2],vu)),1)
    # Explicit new review after the membership commit (synthetic approval).
    fresh=aa(rs[4],'group',gs[2])
    with actor(ar) as x: x.execute(am,fresh)
    check('yeni AM incelemesi audit',scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(fresh[-1],)),1)
    check('yeni AM incelemesi izinli uye',read(vr,rs[4]),(True,True,True))
    check('yeni AM incelemesi listede olmayan',read(wr,rs[4]),(False,False,False))
    # These management RPCs explicitly disallow long-lived transaction snapshots.
    def reject_snapshot(label,role,q,args):
        with actor(role) as x:
            x.execute('BEGIN ISOLATION LEVEL REPEATABLE READ')
            try:
                x.execute(q,args)
                actual='COMMIT'  # would have succeeded; still roll back
            except psycopg.Error as e: actual=e.sqlstate
            finally: x.execute('ROLLBACK')
        check(label,actual,'42501')
        check(label+' audit yok',scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(args[-1],)),0)
    reject_snapshot('AM REPEATABLE READ reddi',ar,am,aa(rs[4],'group',gs[2]))
    reject_snapshot('grup REPEATABLE READ reddi',gr,group,gg(gs[1],'add_user',vu))
    # A reviewed AM group and unrelated basic group must progress independently.
    race('farkli grup AM ve IAM',ar,am,aa(rs[5],'group',gs[3]),gr,group,gg(gs[1],'add_user',vu),{'COMMIT'},require_wait=None)
    check('bagimsiz grup AM durumu',state(rs[5]),('private',True,False))
    def denied(label,role,q,args):
        with actor(role) as x: actual=second(x,q,args)
        check(label,actual,'42501')
        check(label+' audit yok',scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(args[-1],)),0)
    stale=aa(rs[6],'group',gs[4])
    with actor(gr) as x: x.execute(group,gg(gs[4],'add_user',vu))
    denied('eski grup incelemesi reddi',ar,am,stale)
    check('eski inceleme restriction yok',state(rs[6]),('private',False,False))
    fresh2=aa(rs[6],'group',gs[4])
    with actor(ar) as x: x.execute(am,fresh2)
    check('guncel inceleme erisim',read(vr,rs[6]),(True,True,True))
    # A later revision must invalidate existing group grants, including cascaded deletion.
    with c.transaction():
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(tu,a))
        c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(tu,a,VIEWER))
        c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s),(%s,%s,%s)',(gs[5],a,tu,gs[5],a,vu))
    with actor(ar) as x: oldrev=scalar(x,'SELECT cti.v2_get_group_review(%s)',(gs[5],))['group_revision']
    revargs=aa(rs[7],'group',gs[5],oldrev)
    with actor(ar) as x: x.execute(am,revargs)
    check('cascade oncesi diger uye okur',read(vr,rs[7]),(True,True,True))
    with actor(mr) as x: x.execute(member,ma(tu))
    with actor(ar) as x: revnew=scalar(x,'SELECT cti.v2_get_group_review(%s)',(gs[5],))['group_revision']
    check('cascade revision degisti',revnew!=oldrev,True)
    check('eski grup onayi artik okumaz',read(vr,rs[7]),(False,False,False))
    with actor(ar) as x: x.execute(am,aa(rs[7],'group',gs[5]))
    check('yeniden inceleme kalan uye okur',read(vr,rs[7]),(True,True,True))
    with actor(vr) as x:
        try: scalar(x,'SELECT cti.v2_get_group_review(%s)',(gs[5],)); result='ALLOWED'
        except psycopg.Error as e: result=e.sqlstate
    check('viewer grup incelemesi okuyamaz',result,'42501')
    print('29.7B2D:',passed,'kontrol gecti;',len(findings),'bulgu/sinir.',flush=True)
    for f in findings: print('-',f,flush=True)
    return findings

