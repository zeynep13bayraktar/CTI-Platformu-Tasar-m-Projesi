"""29.8B: foreign-group consent lifecycle and concurrency in disposable local cluster."""
import concurrent.futures
import time
import uuid
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from tracked_fixture import assign
scalar = h.scalar
REQ = 'SELECT cti.v2_request_foreign_group(%s,%s,%s,%s,%s)'
DEC = 'SELECT cti.v2_decide_foreign_group(%s,%s,%s,%s,%s)'
AM = 'SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)'
GROUP = 'SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)'

def consent_tests(connect, c, fx):
    a,b,au,ar,au2,ar2,br,col,vs = fx
    passed=0; findings=[]
    def check(label,actual,expected):
        nonlocal passed
        if actual==expected:
            passed+=1; print('OK:',label,flush=True)
        else:
            findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def actor(role):
        x=connect(h.DB)
        x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        return x
    def new_user(name,role):
        u=scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(b,name+'@example.invalid','test:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(u,b))
        dbrole='cti_29_8b_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(dbrole)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(dbrole)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(dbrole,u))
        assign(c,u,b,role)
        return u,dbrole
    def report(name):
        sid='report--'+str(uuid.uuid4()); dt='2026-01-01T00:00:00Z'
        linked=scalar(c,'SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s',(vs[0],))
        payload=dict(type='report',spec_version='2.1',id=sid,name=name,created=dt,modified=dt,published=dt,report_types=['threat-report'],object_refs=[linked])
        c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'report'))
        v=scalar(c,'INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'report',Jsonb(payload),dt,dt))
        c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'private',false)",(v,a))
        return v
    def new_group(name,uid):
        g=scalar(c,'INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(b,name))
        c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(g,b,uid))
        return g
    print('=== 29.8B: FOREIGN GROUP CONSENT ===',flush=True)
    with c.transaction():
        _,ba=new_user('consent_admin','CTI v2 Org Administrator')
        _,ba2=new_user('consent_admin2','CTI v2 Org Administrator')
        _,gm=new_user('consent_group_manager','CTI v2 Group Manager')
        vu=scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,))
        nu,nr=new_user('consent_new_viewer','CTI v2 Viewer')
        g=new_group('29.8B main group',vu)
        gs=new_group('29.8B stale group',vu)
        rs=[report('29.8B '+str(i)) for i in range(6)]
    def revision(gid):
        with actor(ba) as x:
            return scalar(x,'SELECT cti.v2_get_group_review(%s)',(gid,))['group_revision']
    def request(v,gid,seconds=86400):
        with actor(ar) as x:
            return scalar(x,REQ,(v,gid,datetime.now(timezone.utc)+timedelta(seconds=seconds),'Synthetic local consent request',uuid.uuid4()))
    def decision(cid,action,rev=None):
        return (cid,action,rev,'Synthetic local consent decision',uuid.uuid4())
    def entry(v,gid,cid,rev):
        return (v,Jsonb([dict(member_kind='group',member_id=gid,group_revision=str(rev),foreign_consent_id=str(cid))]),'Synthetic local AM review',uuid.uuid4())
    def run(role,q,args):
        with actor(role) as x:
            try:
                x.execute(q,args); return 'COMMIT'
            except psycopg.Error as e:
                return e.sqlstate
    def status(cid):
        return scalar(c,'SELECT status FROM cti.v2_foreign_group_consents WHERE id=%s',(cid,))
    def read(role,v):
        with actor(role) as x:
            return (scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    def audit(rid):
        return scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(rid,))
    def second(x,q,args):
        try:
            x.execute('BEGIN ISOLATION LEVEL READ COMMITTED'); x.execute(q,args); x.execute('COMMIT'); return 'COMMIT'
        except psycopg.Error as e:
            x.execute('ROLLBACK'); return e.sqlstate
    def race(label,r1,q1,args1,r2,q2,args2,expected,wait):
        print('SENARYO:',label,flush=True)
        with actor(r1) as x, actor(r2) as y, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            x.execute('BEGIN ISOLATION LEVEL READ COMMITTED'); x.execute(q1,args1)
            f=pool.submit(second,y,q2,args2); blocked=False
            try:
                until=time.monotonic()+5
                while time.monotonic()<until and not f.done():
                    if scalar(c,'SELECT %s=ANY(pg_blocking_pids(%s))',(x.info.backend_pid,y.info.backend_pid)):
                        blocked=True; break
                    time.sleep(.05)
            finally:
                completed=f.done(); x.execute('COMMIT')
            result=f.result(timeout=20)
        check(label+' coordination',blocked if wait else completed,True)
        check(label+' second result',result,expected)
        check(label+' first audit',audit(args1[-1]),1)
        check(label+' second audit',audit(args2[-1]),int(expected=='COMMIT'))
    rev=revision(g)
    # Both orders of approval/revocation, with independent transactions.
    cid=request(rs[0],g)
    race('approve then revoke',ba,DEC,decision(cid,'approve',rev),ba2,DEC,decision(cid,'revoke'),'COMMIT',True)
    check('approve then revoke final',status(cid),'revoked')
    cid=request(rs[1],g)
    race('revoke then approve',ba,DEC,decision(cid,'revoke'),ba2,DEC,decision(cid,'approve',rev),'42501',True)
    check('revoke then approve final',status(cid),'revoked')
    # Both orders of attaching an approved consent and withdrawing it.
    cid=request(rs[2],g); check('prepare consent 2',run(ba,DEC,decision(cid,'approve',rev)),'COMMIT')
    race('AM then revoke',ar,AM,entry(rs[2],g,cid,rev),ba,DEC,decision(cid,'revoke'),'COMMIT',True)
    check('AM then revoke final access',read(br,rs[2]),(False,False,False))
    cid=request(rs[3],g); check('prepare consent 3',run(ba,DEC,decision(cid,'approve',rev)),'COMMIT')
    race('revoke then AM',ba,DEC,decision(cid,'revoke'),ar,AM,entry(rs[3],g,cid,rev),'42501',False)
    check('revoke then AM final access',read(br,rs[3]),(False,False,False))
    check('rejected AM no member',scalar(c,'SELECT count(*) FROM cti.v2_authorized_members WHERE version_id=%s',(rs[3],)),0)
    # Review invalidated by a legitimate group change before AM attachment.
    old=revision(gs); cid=request(rs[4],gs)
    check('stale prepare consent',run(ba,DEC,decision(cid,'approve',old)),'COMMIT')
    check('group edit before attachment',run(gm,GROUP,(b,gs,'add_user',nu,None,'Synthetic group update',uuid.uuid4())),'COMMIT')
    new=revision(gs); check('group revision rotated',new!=old,True)
    check('old revision rejected',run(ar,AM,entry(rs[4],gs,cid,old)),'42501')
    check('new revision old consent rejected',run(ar,AM,entry(rs[4],gs,cid,new)),'42501')
    check('new viewer no access',read(nr,rs[4]),(False,False,False))
    cid2=request(rs[4],gs); check('new consent approved',run(ba,DEC,decision(cid2,'approve',new)),'COMMIT')
    check('new consent attached',run(ar,AM,entry(rs[4],gs,cid2,new)),'COMMIT')
    check('new reviewed viewer access',read(nr,rs[4]),(True,True,True))
    # Real wall-clock expiry; use DB time so client/server clock skew does not matter.
    with actor(ar) as x:
        expiry=scalar(x,"SELECT clock_timestamp()+interval '6 seconds'")
        cid=scalar(x,REQ,(rs[5],g,expiry,'Synthetic short consent',uuid.uuid4()))
    check('short consent approved',run(ba,DEC,decision(cid,'approve',rev)),'COMMIT')
    check('short consent attached',run(ar,AM,entry(rs[5],g,cid,rev)),'COMMIT')
    check('before expiry access',read(br,rs[5]),(True,True,True))
    remaining=scalar(c,'SELECT greatest(0,extract(epoch FROM (%s::timestamptz-clock_timestamp())))',(expiry,))
    time.sleep(float(remaining)+.2)
    check('after real expiry access',read(br,rs[5]),(False,False,False))
    check('expired consent cannot attach again',run(ar,AM,entry(rs[5],g,cid,rev)),'42501')
    print('29.8B:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    return findings

