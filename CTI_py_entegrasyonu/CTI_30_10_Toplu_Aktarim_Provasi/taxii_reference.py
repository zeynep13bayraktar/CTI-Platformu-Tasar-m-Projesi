"""Local TAXII spool. No PostgreSQL credentials or writes; no publication."""
import argparse, hashlib, json, re, sqlite3, tempfile, time
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parent
API = 'https://attack-taxii.mitre.org/api/v21/'
COLLECTION = 'x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019'
LIMIT = 100
MAX_BYTES = 32 * 1024 * 1024

def need(ok, message):
    if not ok: raise ValueError(message)

def sha(data): return hashlib.sha256(data).hexdigest()
def canon(obj): return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
def now(): return datetime.now(timezone.utc).isoformat()

def unique_pairs(pairs):
    out = {}
    for k,v in pairs:
        need(k not in out, 'Duplicate JSON key')
        out[k] = v
    return out

def parse(raw):
    def bad_constant(_): raise ValueError('Non-JSON number')
    env = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_pairs, parse_constant=bad_constant)
    need(isinstance(env,dict), 'Expected TAXII envelope')
    objs = env.get('objects', [])
    need(isinstance(objs,list) and len(objs)<=LIMIT and all(isinstance(x,dict) for x in objs), 'Invalid TAXII objects')
    more = env.get('more',False)
    need(type(more) is bool, 'Invalid more flag')
    token = env.get('next')
    if more:
        need(isinstance(token,str) and 0<len(token)<=8192, 'Missing next token; stopped safely, no guessed cursor')
        need(bool(objs), 'Empty continuing page; stopped safely')
    else: token = None
    return objs, token

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def fetch(token):
    params={'limit':LIMIT}
    if token is not None: params['next']=token
    url=API+'collections/'+COLLECTION+'/objects/?'+urlencode(params)
    req=Request(url, headers={'Accept':'application/taxii+json;version=2.1','User-Agent':'els-academic-collector/0.7'})
    for attempt in range(3):
        try:
            with build_opener(NoRedirect()).open(req,timeout=60) as r:
                need(r.geturl()==url and r.status==200,'Unexpected response endpoint/status')
                need(r.headers.get('Content-Type','').split(';')[0].strip().lower()=='application/taxii+json','Unexpected content type')
                raw=r.read(MAX_BYTES+1)
                need(len(raw)<=MAX_BYTES,'Response too large')
                return raw, {k:r.headers.get(k) for k in ('Content-Type','X-TAXII-Date-Added-First','X-TAXII-Date-Added-Last','ETag')}
        except HTTPError as exc:
            if exc.code not in (429,500,502,503,504) or attempt==2: raise
            retry=exc.headers.get('Retry-After','')
            # Do not ignore a longer server-requested delay; exit and resume later.
            if retry and (not retry.isdecimal() or int(retry)>60): raise
            time.sleep(max(2**(attempt+1),int(retry) if retry else 0))
        except (URLError,TimeoutError):
            if attempt==2: raise
            time.sleep(2**(attempt+1))

SCHEMA='''
CREATE TABLE IF NOT EXISTS scan (id INTEGER PRIMARY KEY CHECK(id=1), endpoint TEXT NOT NULL, collection TEXT NOT NULL, page_limit INTEGER NOT NULL, created_at TEXT NOT NULL, next_token TEXT, complete INTEGER NOT NULL CHECK(complete IN (0,1)));
CREATE TABLE IF NOT EXISTS pages (n INTEGER PRIMARY KEY, requested_token TEXT, next_token TEXT, received_at TEXT NOT NULL, raw BLOB NOT NULL, sha256 TEXT NOT NULL, headers TEXT NOT NULL, item_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS objects (sha256 TEXT PRIMARY KEY, payload BLOB NOT NULL, stix_id TEXT, version_key TEXT, object_type TEXT, valid INTEGER NOT NULL, errors TEXT NOT NULL, warnings TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS occurrences (page INTEGER NOT NULL REFERENCES pages(n), idx INTEGER NOT NULL, sha256 TEXT NOT NULL REFERENCES objects(sha256), PRIMARY KEY(page,idx));
CREATE INDEX IF NOT EXISTS object_versions ON objects(stix_id,version_key);
'''

def init(c):
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA synchronous=FULL')
    c.executescript(SCHEMA)
    with c:
        c.execute('INSERT OR IGNORE INTO scan VALUES(1,?,?,?,?,NULL,0)',(API,COLLECTION,LIMIT,now()))
    need(c.execute('SELECT endpoint,collection,page_limit FROM scan').fetchone()==(API,COLLECTION,LIMIT),'Scan configuration differs')

def version_key(obj):
    v=obj.get('modified')
    if not isinstance(v,str): return '@unversioned'
    return re.sub(r'\.0+Z$','Z',re.sub(r'(\.[0-9]*[1-9])0+Z$',r'\1Z',v))

def verify(c):
    need(c.execute('PRAGMA quick_check').fetchone()==('ok',),'SQLite integrity check failed')
    need(not c.execute('PRAGMA foreign_key_check').fetchall(),'Broken references')
    expected=None; end=False; count=0; seen=set()
    for n,requested,next_token,raw,digest,items in c.execute('SELECT n,requested_token,next_token,raw,sha256,item_count FROM pages ORDER BY n'):
        count+=1
        need(not end and n==count and requested==expected and sha(raw)==digest,'Page chain/hash mismatch')
        objs,token=parse(raw)
        need(token==next_token and len(objs)==items,'Page metadata mismatch')
        refs=c.execute('SELECT idx,sha256 FROM occurrences WHERE page=? ORDER BY idx',(n,)).fetchall()
        need(refs==[(i,sha(canon(o))) for i,o in enumerate(objs)],'Occurrence mismatch')
        need(token is None or token not in seen,'Repeated pagination cursor')
        if token is not None: seen.add(token)
        expected=token; end=token is None
    for h,p,oid,v,typ in c.execute('SELECT sha256,payload,stix_id,version_key,object_type FROM objects'):
        need(sha(p)==h,'Object hash mismatch')
        o=json.loads(p)
        need((oid,v,typ)==(strfield(o,'id'),version_key(o),strfield(o,'type')),'Object identity mismatch')
    need(c.execute('SELECT next_token,complete FROM scan').fetchone()==(expected,int(end)),'Checkpoint mismatch')

def strfield(o,k): return o.get(k) if isinstance(o.get(k),str) else None

def validate(payload):
    from stix2validator import validate_file, ValidationOptions
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/'object.json'; f.write_bytes(payload)
        r=validate_file(str(f),ValidationOptions(version='2.1'))
        return int(bool(r.is_valid)),json.dumps([str(e) for e in (getattr(r,'errors',None) or [])],ensure_ascii=False),json.dumps([str(e) for e in (getattr(r,'warnings',None) or [])],ensure_ascii=False)

def store(c,raw,headers,requested,validator=validate):
    objs,token=parse(raw)
    # Validation and checkpoint updates are atomic at page granularity.
    with c:
        c.execute('BEGIN IMMEDIATE')
        need(c.execute('SELECT next_token,complete FROM scan').fetchone()==(requested,0),'Concurrent or completed scan')
        if token is not None:
            need(token!=requested and not c.execute('SELECT 1 FROM pages WHERE next_token=?',(token,)).fetchone(),'Repeated pagination cursor')
        n=c.execute('SELECT coalesce(max(n),0)+1 FROM pages').fetchone()[0]
        c.execute('INSERT INTO pages VALUES(?,?,?,?,?,?,?,?)',(n,requested,token,now(),raw,sha(raw),json.dumps(headers),len(objs)))
        for i,o in enumerate(objs):
            p=canon(o); h=sha(p)
            if not c.execute('SELECT 1 FROM objects WHERE sha256=?',(h,)).fetchone():
                valid,errors,warnings=validator(p)
                c.execute('INSERT INTO objects VALUES(?,?,?,?,?,?,?,?)',(h,p,strfield(o,'id'),version_key(o),strfield(o,'type'),valid,errors,warnings))
            c.execute('INSERT INTO occurrences VALUES(?,?,?)',(n,i,h))
        c.execute('UPDATE scan SET next_token=?,complete=? WHERE id=1',(token,int(token is None)))
    return n,len(objs),token

def report(c):
    pages,total=c.execute('SELECT count(*),coalesce(sum(item_count),0) FROM pages').fetchone()
    unique,valid=c.execute('SELECT count(*),coalesce(sum(valid),0) FROM objects').fetchone()
    conflicts=c.execute('SELECT count(*) FROM (SELECT stix_id,version_key FROM objects WHERE valid=1 AND stix_id IS NOT NULL GROUP BY stix_id,version_key HAVING count(*)>1)').fetchone()[0]
    print(f'PAGES: {pages} RECEIVED: {total} UNIQUE_CONTENT: {unique} EXACT_DUPLICATES: {total-unique}')
    print(f'VALID_UNIQUE: {valid} INVALID_UNIQUE: {unique-valid} VERSION_CONFLICT_CANDIDATES: {conflicts}')
    for typ,num in c.execute('SELECT object_type,count(*) FROM objects WHERE valid=1 GROUP BY object_type ORDER BY count(*) DESC,object_type'):
        print('TYPE:',typ,num)
    print('COLLECTION_SCAN_COMPLETE:',bool(c.execute('SELECT complete FROM scan').fetchone()[0]))

def self_test():
    val=lambda p:(1,'[]','[]')
    a={'id':'attack-pattern--a','type':'attack-pattern','modified':'2020-01-01T00:00:00.000Z'}
    b=dict(a,name='different')
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'test.sqlite3'
        with sqlite3.connect(path) as c:
            init(c); verify(c)
            store(c,canon({'objects':[a,a],'more':True,'next':'A+/='}),{},None,val)
            verify(c)
            for bad in [{'objects':[a],'more':True,'next':'A+/='},{'objects':[a],'more':True}]:
                try: store(c,canon(bad),{},'A+/=',val)
                except ValueError: pass
                else: raise AssertionError('Invalid cursor accepted')
            def fail(_): raise RuntimeError('simulated interruption')
            try: store(c,canon({'objects':[b]}),{},'A+/=',fail)
            except RuntimeError: pass
            else: raise AssertionError('Expected interruption')
            verify(c); need(c.execute('SELECT count(*) FROM pages').fetchone()[0]==1,'Partial page persisted')
        with sqlite3.connect(path) as c:
            init(c); verify(c)
            store(c,canon({'objects':[b]}),{},'A+/=',val)
            verify(c)
            need(c.execute('SELECT count(*) FROM objects').fetchone()[0]==2,'Conflict content lost')
            need(c.execute('SELECT count(*) FROM occurrences').fetchone()[0]==3,'Occurrence lost')
            need(c.execute('SELECT complete FROM scan').fetchone()[0]==1,'Not complete')
            c.execute("UPDATE pages SET raw=X'00' WHERE n=1")
            try: verify(c)
            except ValueError: pass
            else: raise AssertionError('Corruption not detected')
    print('SELF TEST OK: resume, exact duplicates, conflicts retained, atomic rollback, cursor errors, tamper detection')

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--pages',type=int,default=3,choices=range(1,101),metavar='1..100')
    ap.add_argument('--scan',default='enterprise_initial')
    ap.add_argument('--status',action='store_true')
    ap.add_argument('--self-test',action='store_true')
    args=ap.parse_args()
    if args.self_test: self_test(); return
    need(re.fullmatch(r'[a-zA-Z0-9_-]{1,60}',args.scan) is not None,'Invalid scan name')
    folder=ROOT/'spool'; folder.mkdir(exist_ok=True)
    path=folder/(args.scan+'.sqlite3')
    if args.status: need(path.is_file(),'Scan not found')
    print('CTI 30.7 | TAXII LOCAL SPOOL | NO POSTGRESQL WRITES')
    with sqlite3.connect(path,timeout=10) as c:
        init(c); verify(c)
        if not args.status:
            for _ in range(args.pages):
                token,complete=c.execute('SELECT next_token,complete FROM scan').fetchone()
                if complete: break
                raw,headers=fetch(token)
                n,num,_=store(c,raw,headers,token)
                print(f'PAGE {n}: {num} objects | committed local checkpoint',flush=True)
                time.sleep(1)
        verify(c); report(c)
    print('SPOOL:',path)
    print('DONE: no PostgreSQL writes; no grants or publication. Scan completion is not a point-in-time snapshot.')

if __name__=='__main__':
    try: main()
    except KeyboardInterrupt:
        print('STOP: interrupted; committed pages retained.'); raise SystemExit(130)
    except Exception as exc:
        print('STOP:',type(exc).__name__,str(exc)[:250]); print('Committed pages retained; no PostgreSQL writes.'); raise SystemExit(1)
