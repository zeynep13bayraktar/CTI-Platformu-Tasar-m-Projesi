"""Rollback-only synthetic authorities; no live account provisioning."""
import uuid
from datetime import datetime, timedelta, timezone
from psycopg import sql

def scalar(c,q,args=()):
    return c.execute(q,args).fetchone()[0]

def assign(c,uid,org,role_name):
    if scalar(c,'SHOW port')!='55432' or scalar(c,'SELECT current_database()')!='cti_platformu_v2_test_20261202_230037' or not scalar(c,'SELECT rolsuper FROM pg_roles WHERE rolname=session_user'):
        raise RuntimeError('Disposable DBA fixture required')
    role=scalar(c,'SELECT id FROM cti.roles WHERE name=%s',(role_name,))
    if role_name in ('CTI v2 Viewer','CTI v2 Analyst'):
        c.execute('INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(uid,org,role)); return
    if role_name not in ('CTI v2 Org Administrator','CTI v2 Marking Manager','CTI v2 IAM Manager','CTI v2 Membership Manager','CTI v2 Group Manager','CTI v2 Role Catalog Manager'):
        raise ValueError('Unexpected fixture role')
    actors=[]
    for req in (True,False):
        name='cti_reg_'+uuid.uuid4().hex
        u=scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,name+'@example.invalid','test:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(u,org))
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(name)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(name)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(name,u))
        c.execute("INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES(%s,%s,%s,%s,false,clock_timestamp(),clock_timestamp()+interval '1 day')",(u,org,req,not req))
        actors.append(name)
    c.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(actors[0])))
    q=scalar(c,'SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)',(org,uid,role,datetime.now(timezone.utc)+timedelta(hours=1),'Synthetic regression fixture',uuid.uuid4()))
    c.execute('RESET SESSION AUTHORIZATION')
    c.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(actors[1])))
    c.execute('SELECT cti.v2_decide_privileged_role(%s,%s,%s,%s)',(q,'approve','Independent synthetic regression approval',uuid.uuid4()))
    c.execute('RESET SESSION AUTHORIZATION')
    if not scalar(c,"SELECT EXISTS(SELECT 1 FROM cti.v2_org_user_roles ur JOIN cti.v2_privileged_requests q ON q.id=ur.v2_privileged_request_id WHERE ur.user_id=%s AND ur.organization_id=%s AND ur.role_id=%s AND q.status='approved' AND q.requested_by<>q.approved_by)",(uid,org,role)):
        raise AssertionError('Tracked fixture assignment absent')
