"""Final-schema cross-stage regression, isolated synthetic database only."""
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL
import final_10f, final_10h, final_11a, final_11b, final_11c, final_11d

SUITES=[('10F',final_10f,51),('10H',final_10h,34),('11A',final_11a,42),('11B',final_11b,29),('11C',final_11c,35),('11D',final_11d,37)]
LIMITS={
 'Real identity and offline production ceremony not validated; API snapshot remains open',
 'Production identity/ceremony and API snapshot not validated',
 'Production auth/API and full regression not validated',
 'Production acceptance not validated',
}

def tests(connect,c,fx):
    # The existing harness applies migrations 1-12 before creating the first
    # fixture. All additional fixtures are created before strict migration,
    # which archives their baseline privileged assignments by design.
    if h.scalar(c,'SHOW port')!=str(h.PORT) or h.scalar(c,'SELECT current_database()')!=h.DB:
        raise RuntimeError('Isolated database required')
    with c.transaction():
        fixtures=[fx]+[h.fixture(c,'_final'+tag.lower()) for tag,_,_ in SUITES[1:]]
        for name in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
    print('FINAL: 21 permanent test migrations applied; two offline procedures remain test-only.',flush=True)
    findings=[]
    for (tag,mod,expected),fixture in zip(SUITES,fixtures):
        print('=== FINAL SCHEMA REGRESSION '+tag+' | expected checks '+str(expected)+' ===',flush=True)
        result=mod.tests(connect,c,fixture)
        findings.extend(tag+': '+f for f in result if f not in LIMITS)
    print('FINAL: all six suites returned. Expected successful checks: 228.',flush=True)
    print('FINAL: new findings:',len(findings),flush=True)
    for f in findings: print('BULGU:',f,flush=True)
    print('LIMIT: earlier management tests need updated tracked-admin fixtures; full historical regression not established.',flush=True)
    print('LIMIT: real IdP, vault, TLS, restore reconciliation and production ceremony not validated.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),'Details suppressed to protect credentials.',flush=True)
        raise SystemExit(1)
