"""Lifecycle candidate. All state changes are synthetic, on the verified disposable cluster only.
"""
import uuid
import psycopg
from datetime import datetime, timedelta, timezone
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from tracked_fixture import assign


def lifecycle(connect, c, fx):
    if h.scalar(c, 'SHOW port') != str(h.PORT) or h.PORT != 55432:
        raise RuntimeError('Disposable cluster required')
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
        try:
            x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
            return x
        except BaseException:
            x.close(); raise
    def scalar(q,args=()): return h.scalar(c,q,args)
    def new_user(label):
        uid=scalar('INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(a,'299b-'+label+'@example.invalid','test:299b:'+label))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,a))
        c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name=%s',(uid,a,'CTI v2 Viewer'))
        role='cti_299a_'+label
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(role,uid))
        return uid,role
    def report(label):
        sid='report--'+str(uuid.uuid4()); dt='2026-01-01T00:00:00Z'
        linked=scalar('SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s',(vs[0],))
        payload=dict(type='report',spec_version='2.1',id=sid,name=label,created=dt,modified=dt,published=dt,report_types=['threat-report'],object_refs=[linked])
        c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'report'))
        v=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'report',Jsonb(payload),dt,dt))
        c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'private',false)",(v,a))
        return v
    def read(role,v):
        with actor(role) as x:
            return (h.scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),h.scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),h.scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    def revision(g): return scalar('SELECT v2_review_revision FROM cti.v2_groups WHERE id=%s',(g,))
    def am(v,entries):
        with actor(ar) as x:
            x.execute('SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(v,Jsonb(entries),'Synthetic lifecycle review',uuid.uuid4()))
    yes=(True,True,True); no=(False,False,False)
    print('=== 29.9B: ACCOUNT LIFECYCLE / CATALOG INVALIDATION ===',flush=True)
    with c.transaction():
        uid,ur=new_user('subject'); uid2,ur2=new_user('remaining'); outsider,orr=new_user('outside')
        direct=report('29.9A direct AM'); grouped=report('29.9A group AM')
        gid=scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(a,'29.9A synthetic group'))
        for member in (uid,uid2):
            c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(gid,a,member))
        # Synthetic setup, NOT an application-side role change.
        rid=scalar('SELECT id FROM cti.roles WHERE name=%s',('CTI v2 Viewer',))
        pid=scalar('SELECT id FROM cti.permissions WHERE code=%s',('stix.object.read',))
        c.execute('INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(%s,%s)',(gid,rid))
    old=revision(gid)
    am(direct,[dict(member_kind='user',member_id=uid)])
    am(grouped,[dict(member_kind='group',member_id=gid,group_revision=str(old))])
    check('direct initial',read(ur,direct),yes)
    check('group initial',read(ur,grouped),yes)
    check('remaining initial',read(ur2,grouped),yes)
    check('outside group denied',read(orr,grouped),no)
    check('outside direct denied',read(orr,direct),no)
    if findings: return findings
    # An independent test-only platform operator. No tenant role receives this authority.
    op='cti_299b_operator'
    c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(op)))
    c.execute(sql.SQL('GRANT cti_v2_lifecycle_operator TO {}').format(sql.Identifier(op)))
    c.execute('CREATE TEMP TABLE cti_12c_operator_marker(id integer)')
    c.execute((h.BASE/'29_10h_offline_operator_TEST.sql').read_text(encoding='utf-8'))
    op_auth=uuid.uuid4()
    c.execute('SELECT pg_temp.cti_operator_transition_test(%s,%s,%s,%s,%s,%s,%s)',(op,'issue',datetime.now(timezone.utc)+timedelta(hours=1),uuid.uuid4(),uuid.uuid4(),'Synthetic final regression authorization',op_auth))
    def denied(role,q,args):
        try:
            with actor(role) as x: x.execute(q,args)
        except psycopg.Error as e: return e.sqlstate=='42501'
        return False
    action_sql='SELECT cti.v2_manage_account(%s,%s,%s,%s)'
    create_sql='SELECT cti.v2_create_account(%s,%s,%s,%s,%s)'
    def args(user,action,r=None): return (user,action,'Synthetic lifecycle action',r or uuid.uuid4())
    def audit(r,action):
        return c.execute("SELECT actor_kind,actor_user_id,organization_id,action,metadata->>'operator_db_role' FROM cti.audit_logs WHERE request_id=%s",(r,)).fetchall()==[('service',None,a,'iam.account.'+action,op)]
    def manage(user,action):
        r=uuid.uuid4()
        with actor(op) as x: x.execute(action_sql,args(user,action,r))
        check(action+' audit',audit(r,action),True)
    def count(table,where,values): return scalar('SELECT count(*) FROM cti.'+table+' WHERE '+where,values)
    check('tenant admin cannot suspend',denied(ar,action_sql,args(uid,'suspend')),True)
    check('viewer cannot offboard',denied(ur,action_sql,args(uid2,'offboard')),True)
    check('operator cannot directly update user',denied(op,'UPDATE cti.users SET is_active=false WHERE id=%s',(uid,)),True)
    check('operator cannot directly alter catalog',denied(op,'DELETE FROM cti.role_permissions WHERE role_id=%s',(rid,)),True)
    check('tenant admin cannot create account',denied(ar,create_sql,(a,'299b-new@example.invalid','test:299b:new','Synthetic',uuid.uuid4())),True)
    check('operator cannot directly read users',denied(op,'SELECT id FROM cti.users WHERE id=%s',(uid,)),True)
    r=uuid.uuid4()
    with actor(op) as x: created=h.scalar(x,create_sql,(a,'299b-created@example.invalid','test:299b:created','Synthetic account',r))
    check('create audit',audit(r,'create'),True)
    check('create home membership',count('v2_org_memberships','user_id=%s AND organization_id=%s',(created,a)),1)
    check('create no roles',count('v2_org_user_roles','user_id=%s',(created,)),0)
    check('create no binding',count('v2_db_actor_bindings','user_id=%s',(created,)),0)
    manage(uid,'suspend')
    check('suspended direct denied',read(ur,direct),no)
    check('suspended group denied',read(ur,grouped),no)
    with actor(ur) as x: check('suspended actor identity',h.scalar(x,'SELECT cti.v2_actor_id()'),None)
    check('suspension keeps revision',revision(gid),old)
    manage(uid,'resume')
    check('resume direct',read(ur,direct),yes)
    check('resume group',read(ur,grouped),yes)
    # Secondary membership and legacy role also need removal.
    c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,b))
    c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(uid,b,rid))
    check('legacy assignment remains forbidden',denied('postgres','INSERT INTO cti.user_roles(user_id,role_id) VALUES(%s,%s)',(uid,rid)),True)
    c.execute('INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref) VALUES(%s,%s,%s)',(uid,a,'marking-definition--'+str(uuid.uuid4())))
    check('offboard fixture clearance exists',count('v2_marking_clearances','user_id=%s',(uid,)),1)
    manage(uid,'offboard')
    check('offboard revision changed',revision(gid)!=old,True)
    check('offboard direct denied',read(ur,direct),no)
    check('offboard group denied',read(ur,grouped),no)
    check('remaining stale group approval denied',read(ur2,grouped),no)
    for table in ('v2_org_memberships','v2_org_user_roles','v2_group_users','v2_marking_clearances','user_roles'):
        check('offboard clears '+table,count(table,'user_id=%s',(uid,)),0)
    check('offboard clears direct AM',count('v2_authorized_members',"member_kind='user' AND member_id=%s",(uid,)),0)
    check('offboard preserves restriction',count('v2_object_restrictions','version_id=%s AND enabled',(direct,)),1)
    check('offboard disables bindings',count('v2_db_actor_bindings','user_id=%s AND enabled',(uid,)),0)
    r=uuid.uuid4()
    check('offboard cannot resume',denied(op,action_sql,args(uid,'resume',r)),True)
    check('rejected resume no audit',count('audit_logs','request_id=%s',(r,)),0)
    manage(uid,'reactivate')
    check('reactivate home membership only',count('v2_org_memberships','user_id=%s',(uid,)),1)
    check('reactivate no roles',count('v2_org_user_roles','user_id=%s',(uid,)),0)
    check('reactivate old binding denied',read(ur,direct),no)
    # Model a separately authorized future identity binding and fresh basic role, solely as fixtures.
    fresh='cti_299b_fresh'
    c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(fresh)))
    c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(fresh)))
    c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(fresh,uid))
    c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(uid,a,rid))
    check('fresh binding/role old direct AM denied',read(fresh,direct),no)
    check('fresh binding/role old group AM denied',read(fresh,grouped),no)
    am(grouped,[dict(member_kind='group',member_id=gid,group_revision=str(revision(gid)))])
    check('new review remaining access',read(ur2,grouped),yes)
    check('new review offboarded member absent',read(fresh,grouped),no)
    before=revision(gid)
    # Unrelated role/group remains independent of the modified catalog entry.
    other=scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(a,'29.9B unrelated group'))
    c.execute('INSERT INTO cti.v2_group_roles(group_id,role_id) SELECT %s,id FROM cti.roles WHERE name=%s',(other,'CTI v2 Analyst'))
    other_rev=revision(other)
    c.execute('DELETE FROM cti.role_permissions WHERE role_id=%s AND permission_id=%s',(rid,pid))
    check('catalog removal closes group',read(ur2,grouped),no)
    check('catalog removal rotates revision',revision(gid)!=before,True)
    check('unrelated group unchanged',revision(other),other_rev)
    removed_rev=revision(gid)
    c.execute('INSERT INTO cti.role_permissions(role_id,permission_id) VALUES(%s,%s)',(rid,pid))
    check('catalog restore rotates again',revision(gid)!=removed_rev,True)
    check('catalog restore does not revive old AM',read(ur2,grouped),no)
    with actor(ar) as x:
        rv=h.scalar(x,'SELECT cti.v2_get_group_review(%s)',(gid,))
    check('review includes permission codes',any(i['role_id']==rid and i['permission_code']=='stix.object.read' for i in rv['role_permissions']),True)
    am(grouped,[dict(member_kind='group',member_id=gid,group_revision=str(revision(gid)))])
    check('catalog new review permits remaining',read(ur2,grouped),yes)
    # The gate is fail-fast for rare platform transitions; independent ordinary RPCs retain shared mode.
    r=uuid.uuid4()
    with actor(ar) as x:
        x.execute('BEGIN')
        try:
            x.execute('SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(grouped,Jsonb([dict(member_kind='group',member_id=gid,group_revision=str(revision(gid)))]),'Gate test',uuid.uuid4()))
            check('ordinary mutation blocks lifecycle',denied(op,action_sql,args(uid2,'suspend',r)),True)
        finally: x.execute('ROLLBACK')
    check('rejected lifecycle no audit',count('audit_logs','request_id=%s',(r,)),0)
    r=uuid.uuid4()
    with actor(op) as x:
        x.execute('BEGIN')
        try:
            x.execute(action_sql,args(uid2,'suspend',r))
            check('lifecycle blocks ordinary mutation',denied(ar,'SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(grouped,Jsonb([]),'Gate test',uuid.uuid4())),True)
        finally: x.execute('ROLLBACK')
    check('rollback lifecycle no audit',count('audit_logs','request_id=%s',(r,)),0)
    check('rollback lifecycle keeps access',read(ur2,grouped),yes)
    # An offboarded TAXII reviewer must not revive their prior release by getting a fresh role later.
    with actor(ar2) as x:
        x.execute('SELECT cti.v2_approve_taxii_release(%s,%s,%s,%s,%s,%s)',(col,vs[0],b,datetime.now(timezone.utc)+timedelta(days=1),'Synthetic reviewer lifecycle',uuid.uuid4()))
    check('reviewer initial release',scalar('SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,vs[0],b)),True)
    manage(au2,'offboard')
    check('reviewer release revoked',scalar('SELECT decision FROM cti.taxii_release_decisions WHERE collection_id=%s AND version_id=%s AND recipient_organization_id=%s',(col,vs[0],b)),'revoked')
    manage(au2,'reactivate')
    with c.transaction(): assign(c,au2,a,'CTI v2 Org Administrator')
    check('reviewer fresh role cannot revive old release',scalar('SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,vs[0],b)),False)
    print('29.9B:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    for x in findings: print('- BULGU:',x,flush=True)
    return findings

