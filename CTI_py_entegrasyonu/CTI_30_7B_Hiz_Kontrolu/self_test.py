"""Offline synthetic tests; no requests to MITRE."""
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime, timezone
from email.utils import format_datetime
from urllib.error import HTTPError, URLError
from email.message import Message
from rate_control import Gate, RateStop, retry_after, exclusive

class Clock:
    def __init__(self): self.t=1800000000; self.waits=[]
    def now(self): return self.t
    def sleep(self,s): self.waits.append(s); self.t+=s

def err(code,retry=None):
    headers=Message()
    if retry is not None: headers['Retry-After']=retry
    return HTTPError('https://example.invalid',code,'synthetic',headers,None)

def check():
    with TemporaryDirectory() as td:
        p=Path(td); t=Clock(); log=lambda *a,**k:None
        def gate(): return Gate(p/'state.sqlite',t.now,t.sleep,log)
        g=gate(); starts=[]
        def ok(): starts.append(t.now()); return 'ok'
        for _ in range(60): assert g.request(ok)=='ok'
        assert all(b-a>=15 for a,b in zip(starts,starts[1:]))
        assert all(sum(s<=x<s+600 for x in starts)<=40 for s in starts)
        print('OK: 60 requests / minimum 15 seconds / <=40 per rolling 600 seconds')
        g.close(); g=gate(); g.request(ok); assert starts[-1]-starts[-2]>=15
        print('OK: request spacing persisted across restart')
        for retry in (None,'120','date'):
            if retry=='date': retry=format_datetime(datetime.fromtimestamp(t.now()+700,tz=timezone.utc),usegmt=True)
            n=[]
            def send():
                n.append(t.now())
                if len(n)==1: raise err(429,retry)
                return 'ok'
            assert g.request(send)=='ok'; assert n[1]-n[0]>=615
            if retry and not retry.isdecimal(): assert n[1]-n[0]>=660
        print('OK: 429 with missing, numeric and HTTP-date Retry-After')
        n=[]
        def long(): n.append(t.now()); raise err(429,'1800')
        try: g.request(long)
        except RateStop: pass
        else: raise AssertionError('Long cooldown ignored')
        assert len(n)==1; g.close(); g=gate()
        try: g.request(ok)
        except RateStop: pass
        else: raise AssertionError('Restart bypassed long cooldown')
        t.t+=1801
        print('OK: long server cooldown stops and survives restart')
        n=[]
        def fail(): n.append(t.now()); raise err(503)
        try: g.request(fail)
        except HTTPError: pass
        else: raise AssertionError('Retries unbounded')
        assert len(n)==3 and all(b-a>=15 for a,b in zip(n,n[1:]))
        n=[]
        def bad(): n.append(t.now()); raise err(400)
        try: g.request(bad)
        except HTTPError: pass
        else: raise AssertionError('400 accepted')
        assert len(n)==1
        print('OK: bounded transient retry and no retry on 400')
        try: g.request(lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
        except KeyboardInterrupt: pass
        g.close(); g=gate(); before=t.now(); g.request(ok); assert t.now()-before>=615
        g.close(); print('OK: interrupted request retains conservative cooldown')
        with exclusive(p/'lock'):
            try:
                with exclusive(p/'lock'): raise AssertionError('Parallel lock acquired')
            except RateStop: pass
        with exclusive(p/'lock'): pass
        print('OK: concurrent patched process blocked; lock released')
    print('SELF TEST PASSED (offline)')
if __name__=='__main__': check()
