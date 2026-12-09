"""Use original verified 30.7 spool format, with persistent rate limiting."""
import argparse, hashlib, importlib.util, re, sqlite3
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, build_opener
from rate_control import Gate, exclusive

ROOT=Path(__file__).resolve().parent
ORIGINAL=ROOT.parent/'CTI_30_7_MITRE_Toplayici'
ORIGINAL_SHA='147108c94347d654e37cb2e9c4371b26aaeca8a16e4ba3c7056d61c659afb29d'

def load_original():
    p=ORIGINAL/'cti_30_7_collect.py'
    if not p.is_file(): raise RuntimeError('Original 30.7 collector not found next to 30.7B folder')
    if hashlib.sha256(p.read_bytes()).hexdigest()!=ORIGINAL_SHA: raise RuntimeError('Original collector differs from tested file; no requests or spool changes')
    spec=importlib.util.spec_from_file_location('original_307',p)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m

def fetch_once(m,token):
    params={'limit':m.LIMIT}
    if token is not None: params['next']=token
    url=m.API+'collections/'+m.COLLECTION+'/objects/?'+urlencode(params)
    req=Request(url,headers={'Accept':'application/taxii+json;version=2.1','User-Agent':'els-academic-collector/0.7b'})
    with build_opener(m.NoRedirect()).open(req,timeout=60) as r:
        m.need(r.geturl()==url and r.status==200,'Unexpected response endpoint/status')
        m.need(r.headers.get('Content-Type','').split(';')[0].strip().lower()=='application/taxii+json','Unexpected content type')
        raw=r.read(m.MAX_BYTES+1)
        m.need(len(raw)<=m.MAX_BYTES,'Response too large')
        return raw,{k:r.headers.get(k) for k in ('Content-Type','X-TAXII-Date-Added-First','X-TAXII-Date-Added-Last','ETag')}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--pages',type=int,choices=range(1,101),default=100,metavar='1..100')
    p.add_argument('--scan',default='enterprise_initial')
    p.add_argument('--status',action='store_true')
    args=p.parse_args()
    m=load_original()
    m.need(re.fullmatch(r'[a-zA-Z0-9_-]{1,60}',args.scan) is not None,'Invalid scan name')
    folder=ORIGINAL/'spool'
    path=folder/(args.scan+'.sqlite3')
    # Do not silently create a new scan for this continuation tool.
    m.need(path.is_file(),'Existing spool not found; do not start a new scan accidentally')
    print('CTI 30.7B | RATE CONTROL / SAME LOCAL SPOOL | NO POSTGRESQL WRITES',flush=True)
    with exclusive(folder/'mitre_rate.lock'):
        # mode=rw prevents silent creation if the expected file disappeared.
        c=sqlite3.connect(path.resolve().as_uri()+'?mode=rw',uri=True,timeout=10)
        try:
            c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA synchronous=FULL')
            m.need(c.execute('SELECT endpoint,collection,page_limit FROM scan WHERE id=1').fetchone()==(m.API,m.COLLECTION,m.LIMIT),'Scan configuration differs')
            m.verify(c); print('EXISTING SPOOL VERIFIED',flush=True); m.report(c)
            if not args.status:
                gate=Gate(folder/'mitre_rate_state.sqlite3')
                try:
                    for _ in range(args.pages):
                        token,complete=c.execute('SELECT next_token,complete FROM scan WHERE id=1').fetchone()
                        if complete: break
                        raw,headers=gate.request(lambda:fetch_once(m,token))
                        n,num,_=m.store(c,raw,headers,token)
                        print(f'PAGE {n}: {num} objects | committed local checkpoint',flush=True)
                finally: gate.close()
            m.verify(c); m.report(c)
        finally: c.close()
    print('SPOOL:',path)
    print('DONE: no PostgreSQL writes; no grants or publication. Scan completion is not a point-in-time snapshot.')

if __name__=='__main__':
    try: main()
    except KeyboardInterrupt:
        print('STOP: interrupted; committed pages and cooldown retained.'); raise SystemExit(130)
    except Exception as e:
        print('STOP:',type(e).__name__,str(e)[:300]); print('Committed pages and saved cooldown retained; no PostgreSQL writes.'); raise SystemExit(1)
