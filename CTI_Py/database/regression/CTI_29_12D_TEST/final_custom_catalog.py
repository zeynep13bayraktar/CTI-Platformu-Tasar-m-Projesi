"""29.9C local synthetic catalog tests. Source schema/catalog only, no source mutation."""
import uuid
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from tracked_fixture import assign


def tests(connect,c,fx):
    if h.scalar(c,'SHOW port') != '55432': raise RuntimeError('Disposable cluster required')
    a,b,au,ar,au2,ar2,br,col,vs=fx
    checks=0; findings=[]
    def check(label,actual,expected):
        nonlocal checks
        if actual==expected: checks+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,'expected:',expected,'got:',actual,flush=True)
    def scalar(q,args=()): return h.scalar(c,q,args)
    def actor(role):
        x=connect(h.DB)
        try: x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
        except BaseException: x.close(); raise
    def denied(role,q,args=()):
        try:
            with actor(role) as x: x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate != '42501': print('SQLSTATE:',e.sqlstate,str(e),flush=True)
            return e.sqlstate=='42501'
        return False
    def new_user(label,org,roles=()):
        uid=scalar('INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,'299c-'+label+'@example.invalid','test:299c:'+label))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
        role='cti_299c_'+label
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(role,uid))
        for name in roles: assign(c,uid,org,name)
        return uid,role
    def report(label):
        sid='report--'+str(uuid.uuid4()); dt='2026-01-01T00:00:00Z'; linked=scalar('SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s',(vs[0],))
        payload=dict(type='report',spec_version='2.1',id=sid,name=label,created=dt,modified=dt,published=dt,report_types=['threat-report'],object_refs=[linked])
        c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'report'))
        v=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'report',Jsonb(payload),dt,dt))
        c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility,redistribution_allowed) VALUES(%s,%s,'private',false)",(v,a))
        return v
    def group(org,name,member=None):
        g=scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(org,name))
        if member is not None: c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(g,org,member))
        return g
    def rev(g): return scalar('SELECT v2_review_revision FROM cti.v2_groups WHERE id=%s',(g,))
    def read(role,v):
        with actor(role) as x:
            return (h.scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),h.scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),h.scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    def perm(u,o,p): return scalar('SELECT cti.v2_has_permission(%s,%s,%s)',(u,o,p))
    def audit(req,who,org,action): return c.execute('SELECT actor_user_id,organization_id,action FROM cti.audit_logs WHERE request_id=%s',(req,)).fetchall()==[(who,org,action)]
    def no_audit(req): return scalar('SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(req,))==0
    def am(v,g):
        with actor(ar) as x: x.execute('SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(v,Jsonb([dict(member_kind='group',member_id=g,group_revision=str(rev(g)))]),'Synthetic group review',uuid.uuid4()))
    manage_sql='SELECT cti.v2_manage_custom_role(%s,%s,%s,%s,%s,%s,%s,%s)'
    review_sql='SELECT cti.v2_review_custom_role(%s,%s)'
    assign_sql='SELECT cti.v2_assign_custom_role(%s,%s,%s,%s,%s,%s,%s,%s)'
    read_code='stix.object.read'; source='source.document.read'; taxii='taxii.collection.read'
    def margs(org,role,action,label=None,codes=None,revision=None,req=None): return (org,role,action,label,codes,revision,'Synthetic catalog reason',req or uuid.uuid4())
    def aargs(org,role,revision,action,user=None,grp=None,req=None): return (org,role,revision,action,user,grp,'Synthetic assignment',req or uuid.uuid4())
    def review(role,org,rid):
        with actor(role) as x: return h.scalar(x,review_sql,(org,rid))
    def revision(role,org,rid): return uuid.UUID(review(role,org,rid)['revision'])
    def perform(role,q,args):
        with actor(role) as x: return h.scalar(x,q,args)
    print('=== 29.9C: TENANT CUSTOM ROLE CATALOG ===',flush=True)
    with c.transaction():
        cm,cmr=new_user('catalog',a,['CTI v2 Role Catalog Manager']); im,imr=new_user('iam',a,['CTI v2 IAM Manager']); gm,gmr=new_user('group',a,['CTI v2 Group Manager'])
        cm_b,cmbr=new_user('catalog_b',b,['CTI v2 Role Catalog Manager']); im_b,imbr=new_user('iam_b',b,['CTI v2 IAM Manager']); gm_b,gmbr=new_user('group_b',b,['CTI v2 Group Manager'])
        direct,dr=new_user('direct',a); member,mr=new_user('member',a); foreign,fr=new_user('foreign',b); outsider,orr=new_user('outside',a)
        g=group(a,'Custom group',member); other=group(a,'Unrelated group',outsider); gb=group(b,'Foreign group',foreign)
        self_group=group(a,'Group manager own group',gm)
        v=report('Custom direct report'); w=report('Custom group report')
    yes=(True,True,True); no=(False,False,False)
    check('catalog manager no automatic read',read(cmr,v),no)
    check('IAM manager cannot create',denied(imr,manage_sql,margs(a,None,'create','SOC intern',[read_code])),True)
    check('viewer cannot create',denied(br,manage_sql,margs(b,None,'create','SOC intern',[read_code])),True)
    check('foreign catalog manager cannot create in A',denied(cmbr,manage_sql,margs(a,None,'create','SOC intern',[read_code])),True)
    check('empty permission list denied',denied(cmr,manage_sql,margs(a,None,'create','Empty',[])),True)
    check('privileged permission denied',denied(cmr,manage_sql,margs(a,None,'create','Elevated',['tenant.role.catalog.manage'])),True)
    check('mixed permission denied',denied(cmr,manage_sql,margs(a,None,'create','Mixed',[read_code,'stix.object.members.manage'])),True)
    check('duplicate permission denied',denied(cmr,manage_sql,margs(a,None,'create','Duplicate',[read_code,read_code])),True)
    check('null permission denied',denied(cmr,manage_sql,margs(a,None,'create','Null',[read_code,None])),True)
    check('direct catalog table write denied',denied(cmr,"UPDATE cti.roles SET description='changed'"),True)
    check('direct assignment denied',denied(imr,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,1)',(direct,a)),True)
    req=uuid.uuid4(); rid=perform(cmr,manage_sql,margs(a,None,'create','SOC intern',[read_code],req=req)); r1=revision(cmr,a,rid)
    check('create audit',audit(req,cm,a,'iam.catalog.create'),True)
    check('created role has exact codes',review(imr,a,rid)['codes'],[read_code])
    check('new role no assignment',scalar('SELECT count(*) FROM cti.v2_org_user_roles WHERE role_id=%s',(rid,)),0)
    check('duplicate label denied',denied(cmr,manage_sql,margs(a,None,'create','soc INTERN',[read_code])),True)
    other_r=perform(cmbr,manage_sql,margs(b,None,'create','SOC intern',[read_code])); rb=revision(cmbr,b,other_r)
    check('same display label across orgs allowed',other_r!=rid,True)
    check('viewer cannot review catalog',denied(dr,review_sql,(a,rid)),True)
    check('foreign catalog manager cannot review A',denied(cmbr,review_sql,(a,rid)),True)
    check('wrong org id cannot review A role',denied(cmbr,review_sql,(b,rid)),True)
    builtin=scalar("SELECT id FROM cti.roles WHERE name='CTI v2 Viewer'")
    check('system role replacement denied',denied(cmr,manage_sql,margs(a,builtin,'replace',codes=[source],revision=r1)),True)
    check('system role retirement denied',denied(cmr,manage_sql,margs(a,builtin,'retire',revision=r1)),True)
    check('foreign role replacement denied',denied(cmbr,manage_sql,margs(b,rid,'replace',codes=[source],revision=r1)),True)
    check('catalog manager cannot assign',denied(cmr,assign_sql,aargs(a,rid,r1,'grant',user=direct)),True)
    check('IAM self assignment denied',denied(imr,assign_sql,aargs(a,rid,r1,'grant',user=im)),True)
    check('IAM cross-org target denied',denied(imr,assign_sql,aargs(a,rid,r1,'grant',user=foreign)),True)
    check('foreign role in B denied',denied(imbr,assign_sql,aargs(b,rid,r1,'grant',user=foreign)),True)
    check('B role in A denied',denied(imr,assign_sql,aargs(a,other_r,rb,'grant',user=direct)),True)
    check('unknown revision denied',denied(imr,assign_sql,aargs(a,rid,uuid.uuid4(),'grant',user=direct)),True)
    check('group manager cannot grant to self through group',denied(gmr,assign_sql,aargs(a,rid,r1,'grant',grp=self_group)),True)
    check('foreign group denied',denied(gmr,assign_sql,aargs(a,rid,r1,'grant',grp=gb)),True)
    name=scalar('SELECT name FROM cti.roles WHERE id=%s',(rid,))
    check('old basic direct API cannot assign custom role',denied(imr,'SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(a,direct,name,'Synthetic',uuid.uuid4())),True)
    check('old basic group API cannot assign custom role',denied(gmr,'SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)',(a,g,'grant_role',None,name,'Synthetic',uuid.uuid4())),True)
    def direct_guard(q,args):
        try:
            with c.transaction(): c.execute(q,args)
        except psycopg.Error as e: return e.sqlstate=='42501'
        return False
    check('legacy assignment guard',direct_guard('INSERT INTO cti.user_roles(user_id,role_id) VALUES(%s,%s)',(direct,rid)),True)
    check('cross-org direct assignment guard',direct_guard('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(foreign,b,rid)),True)
    check('cross-org group assignment guard',direct_guard('INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(%s,%s)',(gb,rid)),True)
    check('before assignment no direct read',read(dr,v),no)
    req=uuid.uuid4(); perform(imr,assign_sql,aargs(a,rid,r1,'grant',user=direct,req=req)); check('direct grant audit',audit(req,im,a,'iam.custom.grant'),True)
    check('direct read after grant',read(dr,v),yes)
    check('direct grant no source read',perm(direct,a,source),False)
    check('duplicate grant denied',denied(imr,assign_sql,aargs(a,rid,r1,'grant',user=direct)),True)
    req=uuid.uuid4(); perform(gmr,assign_sql,aargs(a,rid,r1,'grant',grp=g,req=req)); check('group grant audit',audit(req,gm,a,'iam.custom.grant'),True)
    check('group read after grant',read(mr,w),yes)
    # Group can still use ordinary member management while it is not AM-bound.
    with actor(gmr) as x: x.execute('SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)',(a,g,'add_user',outsider,None,'Synthetic',uuid.uuid4()))
    check('basic group member management supports scoped read role',read(orr,w),yes)
    with actor(gmr) as x: x.execute('SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)',(a,g,'remove_user',outsider,None,'Synthetic',uuid.uuid4()))
    check('group removal closes outsider',read(orr,w),no)
    am(w,g); check('AM group reviewed access',read(mr,w),yes)
    check('AM group not directly editable',denied(gmr,assign_sql,aargs(a,rid,r1,'revoke',grp=g)),True)
    old_g=rev(g); old_other=rev(other)
    req=uuid.uuid4(); check('unchanged codes denied',denied(cmr,manage_sql,margs(a,rid,'replace',codes=[read_code],revision=r1,req=req)),True); check('unchanged no audit',no_audit(req),True)
    req=uuid.uuid4(); check('stale role edit denied',denied(cmr,manage_sql,margs(a,rid,'replace',codes=[read_code,source],revision=uuid.uuid4(),req=req)),True); check('stale edit no audit',no_audit(req),True)
    # Catalog transaction and ordinary IAM mutation exclude each other, rollback preserves state.
    req=uuid.uuid4()
    with actor(cmr) as x:
        x.execute('BEGIN')
        try:
            x.execute(manage_sql,margs(a,rid,'replace',codes=[read_code,source],revision=r1,req=req))
            check('catalog maintenance blocks ordinary assignment',denied(imr,assign_sql,aargs(a,rid,r1,'grant',user=outsider)),True)
        finally: x.execute('ROLLBACK')
    check('rollback catalog no audit',no_audit(req),True); check('rollback keeps role revision',revision(cmr,a,rid),r1); check('rollback keeps direct access',read(dr,v),yes); check('rollback keeps group access',read(mr,w),yes)
    req=uuid.uuid4()
    with actor(imr) as x:
        x.execute('BEGIN')
        try:
            x.execute(assign_sql,aargs(a,rid,r1,'grant',user=outsider))
            check('ordinary assignment blocks catalog maintenance',denied(cmr,manage_sql,margs(a,rid,'replace',codes=[read_code,source],revision=r1,req=req)),True)
        finally: x.execute('ROLLBACK')
    check('blocked catalog no audit',no_audit(req),True)
    req=uuid.uuid4(); perform(cmr,manage_sql,margs(a,rid,'replace',codes=[read_code,source],revision=r1,req=req)); r2=revision(cmr,a,rid)
    check('replace audit',audit(req,cm,a,'iam.catalog.replace'),True)
    check('replace changes revision',r2!=r1,True)
    check('replace updates permission list',review(cmr,a,rid)['codes'],[source,read_code])
    check('replace removes direct assignments',scalar('SELECT count(*) FROM cti.v2_org_user_roles WHERE role_id=%s',(rid,)),0)
    check('replace removes group assignments',scalar('SELECT count(*) FROM cti.v2_group_roles WHERE role_id=%s',(rid,)),0)
    check('replace changes reviewed group revision',rev(g)!=old_g,True)
    check('unrelated group revision preserved',rev(other),old_other)
    check('old direct access not revived',read(dr,v),no)
    check('old group access not revived',read(mr,w),no)
    check('new permission not automatically granted',perm(direct,a,source),False)
    check('stale assignment denied',denied(imr,assign_sql,aargs(a,rid,r1,'grant',user=direct)),True)
    req=uuid.uuid4(); perform(imr,assign_sql,aargs(a,rid,r2,'grant',user=direct,req=req)); check('reviewed new assignment audit',audit(req,im,a,'iam.custom.grant'),True)
    check('explicit fresh grant read',read(dr,v),yes); check('explicit fresh grant source',perm(direct,a,source),True)
    check('new group grant needs removal of old AM binding',denied(gmr,assign_sql,aargs(a,rid,r2,'grant',grp=g)),True)
    with actor(ar) as x: x.execute('SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(w,Jsonb([]),'Remove old AM group before new review',uuid.uuid4()))
    perform(gmr,assign_sql,aargs(a,rid,r2,'grant',grp=g)); check('empty restriction still denies',read(mr,w),no)
    am(w,g); check('fresh group review restores access',read(mr,w),yes)
    req=uuid.uuid4(); perform(imr,assign_sql,aargs(a,rid,r2,'revoke',user=direct,req=req)); check('revoke audit',audit(req,im,a,'iam.custom.revoke'),True); check('revoke closes direct',read(dr,v),no)
    perform(imr,assign_sql,aargs(a,rid,r2,'grant',user=direct))
    req=uuid.uuid4(); perform(cmr,manage_sql,margs(a,rid,'retire',revision=r2,req=req)); r3=revision(cmr,a,rid)
    check('retire audit',audit(req,cm,a,'iam.catalog.retire'),True)
    check('retire flag',review(cmr,a,rid)['retired'],True); check('retire revision changed',r3!=r2,True)
    check('retire empty permission list',review(cmr,a,rid)['codes'],[])
    check('retired direct access denied',read(dr,v),no); check('retired group access denied',read(mr,w),no)
    check('retired role cannot assign',denied(imr,assign_sql,aargs(a,rid,r3,'grant',user=direct)),True)
    check('retired role cannot edit',denied(cmr,manage_sql,margs(a,rid,'replace',codes=[read_code],revision=r3)),True)
    check('retired label reserved',denied(cmr,manage_sql,margs(a,None,'create','SOC intern',[read_code])),True)
    check('other organization role unchanged',revision(cmbr,b,other_r),rb)
    # Manager's role cannot be modified using custom catalog RPC. All direct writes stay restricted.
    # Even an authorized actor must not change catalog/assignments under a transaction-old snapshot.
    for role,q,params,label in ((cmbr,manage_sql,margs(b,other_r,'replace',codes=[source],revision=rb),'catalog'),(imbr,assign_sql,aargs(b,other_r,rb,'grant',user=foreign),'assignment')):
        with actor(role) as x:
            x.execute('BEGIN ISOLATION LEVEL REPEATABLE READ')
            try:
                try: x.execute(q,params)
                except psycopg.Error as e: check(label+' REPEATABLE READ denied',e.sqlstate,'42501')
                else: check(label+' REPEATABLE READ denied',False,True)
            finally: x.execute('ROLLBACK')
        check(label+' REPEATABLE READ no audit',no_audit(params[-1]),True)
    check('catalog manager still cannot assign basic roles',denied(cmr,'SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(a,direct,'CTI v2 Viewer','Synthetic',uuid.uuid4())),True)
    print('29.9C:',checks,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    for f in findings: print('- BULGU:',f,flush=True)
    return findings

