"""Final candidate regression; synthetic local cluster only."""
import traceback
from pathlib import Path
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL
from tracked_fixture import assign
import final_concurrency_share as share
import final_concurrency_group as group
import final_concurrency_consent as consent
import final_custom_catalog as catalog
import final_account_lifecycle as lifecycle

SUITES=[('share',share.tests,16),('group',group.tests,64),('consent',consent.consent_tests,37),('catalog',catalog.tests,91),('lifecycle',lifecycle.lifecycle,65)]

def tests(connect,c,fx):
    if h.scalar(c,'SHOW port')!=str(h.PORT) or h.scalar(c,'SELECT current_database()')!=h.DB:
        raise RuntimeError('Isolated cluster required')
    with c.transaction():
        print("ISLEM: additional isolated fixtures",flush=True)
        fixtures=[fx]+[h.fixture(c,'_12c'+tag) for tag,_,_ in SUITES[1:]]
        print("ISLEM: final schema migrations",flush=True)
        for name in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
        print("ISLEM: tracked synthetic administrator assignments",flush=True)
        for a,b,au,ar,au2,ar2,br,col,vs in fixtures:
            assign(c,au,a,'CTI v2 Org Administrator')
            assign(c,au2,a,'CTI v2 Org Administrator')
    print('FINAL: 21 permanent test migrations applied. Tracked synthetic administrators only.',flush=True)
    findings=[]
    for (tag,run,expected),fixture in zip(SUITES,fixtures):
        print('=== FINAL REGRESSION:',tag,'| expected:',expected,'===',flush=True)
        result=run(connect,c,fixture)
        findings.extend(tag+': '+f for f in result)
    print('29.12C: five suites returned; expected functional checks: 273; findings:',len(findings),flush=True)
    for f in findings: print('BULGU:',f,flush=True)
    print('LIMIT: historical governance and deployment acceptance still require review; production IdP/vault/TLS not validated.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),str(exc) if isinstance(exc,AssertionError) else 'Details suppressed; inspect last test label.',flush=True)
        # Locations only: do not print source expressions, locals or credentials.
        for frame in traceback.extract_tb(exc.__traceback__):
            print('TRACE:',Path(frame.filename).name,frame.lineno,frame.name,flush=True)
        raise SystemExit(1)
