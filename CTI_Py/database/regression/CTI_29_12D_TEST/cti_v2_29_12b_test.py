"""29.12B: final-schema historical RPC regression, disposable cluster only."""
import importlib
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL

SUITES=[('paylasim', 26), ('ortak_istihbarat', 44), ('authorized_members', 75), ('marking', 62), ('iam_basic', 59), ('iam_members_groups', 91), ('taxii_release', 58), ('integrated_probe', 62)]

def inventory(c):
    tables=['users','organizations','roles','permissions','role_permissions','v2_org_memberships','v2_org_user_roles','v2_db_actor_bindings','v2_privileged_authorities','v2_privileged_requests','audit_logs','stix_objects','stix_object_versions','v2_group_roles','v2_groups','v2_group_users','organization_object_grants','taxii_release_decisions']
    return ([h.scalar(c,'SELECT count(*) FROM cti.'+t) for t in tables],c.execute('SELECT rolname FROM pg_roles ORDER BY rolname').fetchall(),c.execute("SELECT p.oid,pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.prokind='f' ORDER BY p.oid").fetchall())

def tests(connect,c,fx):
    if h.scalar(c,'SHOW port')!=str(h.PORT) or h.scalar(c,'SELECT current_database()')!=h.DB:
        raise RuntimeError('Isolated cluster required')
    with c.transaction():
        for name in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
    baseline=inventory(c)
    findings=[]
    for tag,expected in SUITES:
        print('=== FINAL RPC REGRESSION:',tag,'| expected:',expected,'===',flush=True)
        result=importlib.import_module('final_rpc_'+tag).run(c)
        findings.extend(tag+': '+f for f in result)
        if inventory(c)!=baseline:
            raise AssertionError('Fixture rollback or final schema preservation failed: '+tag)
        print('OK: fixture rollback and final schema preserved',flush=True)
    print('29.12B: eight RPC suites returned; expected functional checks: 477; findings:',len(findings),flush=True)
    print('LIMIT: historical concurrency, custom roles, account lifecycle and other historical suites not rerun here; full acceptance open.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),str(exc) if isinstance(exc,AssertionError) else 'Details suppressed; inspect last test label.',flush=True)
        raise SystemExit(1)
