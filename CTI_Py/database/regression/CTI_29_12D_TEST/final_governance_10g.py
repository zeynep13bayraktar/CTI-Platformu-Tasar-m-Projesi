"""Legacy assignment retirement and existing root regression, disposable cluster only."""
from datetime import datetime, timedelta, timezone
import uuid
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h


def tests(connect, c, fx):
    a,b,*_=fx
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate!=state: raise
            return True
        return False
    def actor(role):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
    def permission(u,org=a,code='stix.object.read'): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(u,org,code))
    print('=== 29.10G FINAL: LEGACY ASSIGNMENT RETIREMENT ===',flush=True)
    viewer_role=h.scalar(c,"SELECT id FROM cti.roles WHERE name='CTI v2 Viewer'")
    b_viewer=h.scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(fx[6],))
    check('legacy initially empty',h.scalar(c,'SELECT count(*) FROM cti.user_roles'),0)
    check('legacy normal insert denied',deny(c,'INSERT INTO cti.user_roles(user_id,role_id) VALUES(%s,%s)',(b_viewer,viewer_role)))
    check('legacy update denied even empty',deny(c,'UPDATE cti.user_roles SET role_id=role_id WHERE false'))
    check('legacy insert select denied',deny(c,'INSERT INTO cti.user_roles(user_id,role_id) SELECT %s,%s WHERE false',(b_viewer,viewer_role)))
    check('legacy still empty',h.scalar(c,'SELECT count(*) FROM cti.user_roles'),0)
    check('legacy trigger always enabled',h.scalar(c,"SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='cti.user_roles'::regclass AND tgname='v2_legacy_assignment_closed'"),'A')
    check('legacy RLS retained',h.scalar(c,"SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='cti.user_roles'::regclass"))
    check('v2 viewer permission preserved',permission(b_viewer,b))
    with actor(fx[6]) as x:
        check('tenant legacy insert denied',deny(x,'INSERT INTO cti.user_roles(user_id,role_id) VALUES(%s,%s)',(b_viewer,viewer_role)))
        check('v2 viewer shared predicate',h.scalar(x,'SELECT cti.v2_can_read_version(%s)',(fx[8][0],)))
        check('v2 viewer direct RLS',h.scalar(x,'SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(fx[8][0],)),1)
    # The legacy read branch in the 28 migration must have been replaced by 29.6.
    check('TAXII candidate uses v2 eligibility',h.scalar(c,"SELECT position('v2_taxii_release_eligible' in pg_get_functiondef('cti.is_taxii_export_candidate(uuid,bigint,bigint)'::regprocedure))>0"))
    check('TAXII candidate no legacy table reference',h.scalar(c,"SELECT position('cti.user_roles' in pg_get_functiondef('cti.is_taxii_export_candidate(uuid,bigint,bigint)'::regprocedure))=0"))
    print('29.10G final:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: migration refusal on nonempty legacy was tested in 29.10G; offboarding was retested in 29.12C.',flush=True)
    return findings

