"""Final governance regression. Only the isolated synthetic cluster is used."""
import traceback
from pathlib import Path
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL
from tracked_fixture import assign
import final_governance_10a as a
import final_governance_10b as b
import final_governance_10c as cmod
import final_governance_10d as d
import final_governance_10e as e
import final_governance_10g as g
SUITES=[('10A',a),('10B',b),('10C',cmod),('10D',d),('10E',e),('10G',g)]

def tests(connect,c,fx):
    if h.scalar(c,'SHOW port')!=str(h.PORT) or h.scalar(c,'SELECT current_database()')!=h.DB:
        raise RuntimeError('Isolated cluster required')
    with c.transaction():
        print('ISLEM: separate governance fixtures',flush=True)
        fixtures=[fx]+[h.fixture(c,'_12d'+tag.lower()) for tag,_ in SUITES[1:]]
        print('ISLEM: final schema migrations',flush=True)
        for name in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
        # Only 10B needs an ordinary tracked Org Administrator. Other suites
        # intentionally inspect former/absent privileged assignments.
        org,_,uid,*_=fixtures[1]
        assign(c,uid,org,'CTI v2 Org Administrator')
    print('FINAL: 21 permanent test migrations applied.',flush=True)
    findings=[]
    for (tag,mod),fixture in zip(SUITES,fixtures):
        print('=== FINAL GOVERNANCE REGRESSION:',tag,'===',flush=True)
        findings.extend(tag+': '+x for x in mod.tests(connect,c,fixture))
    print('29.12D: six governance suites returned; findings:',len(findings),flush=True)
    for f in findings: print('BULGU:',f,flush=True)
    print('LIMIT: historical transition tests are separate; deployment restore, actual identity, production ceremony, vault, TLS and endpoint/TAXII integration not validated.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),'Details suppressed; inspect last test label.',flush=True)
        for frame in traceback.extract_tb(exc.__traceback__):
            print('TRACE:',Path(frame.filename).name,frame.lineno,frame.name,flush=True)
        raise SystemExit(1)
