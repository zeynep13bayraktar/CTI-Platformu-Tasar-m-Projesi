"""Bounded TAXII catch-up staging; no PostgreSQL writes, no applied cursor."""
import argparse, getpass, hashlib, json, sqlite3, ssl, re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from contextlib import closing
from collections import Counter
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler
from urllib.parse import urlencode
import taxii_format as t
from rate_control import Gate, exclusive
from cti_worker_live import validate

BASE=Path(__file__).resolve().parent
ROOT=BASE.parent
START='2026-11-04T00:00:00Z'
URL=t.API+'collections/'+t.COLLECTION+'/objects/'
PILOT=ROOT/'CTI_32_5_Gercek_Worker_Dongusu'/'reports'/'20261203_142516'/'report.json'
SPOOL=ROOT/'CTI_30_7_MITRE_Toplayici'/'spool'
STATE=BASE/'state'
need=t.need

def dt(s):
    need(isinstance(s,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z',s) is not None,'Unsupported UTC timestamp; no cursor advanced')
    return datetime.fromisoformat(s[:-1]+'+00:00')

def iso(d): return d.isoformat().replace('+00:00','Z')

def request_url(token):
    p={'limit':100,'added_after':START}
    if token is not None: p['next']=token
    return URL+'?'+urlencode(p)

def fetch(token):
    url=request_url(token)
    req=Request(url,headers={'Accept':'application/taxii+json;version=2.1','User-Agent':'els-academic-incremental/0.32.6'})
    opener=build_opener(ProxyHandler({}),t.NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(req,timeout=60) as r:
        need(r.status==200 and r.geturl()==url,'Unexpected HTTP response')
        need(r.headers.get('Content-Type','').split(';')[0].strip().lower()=='application/taxii+json','Unexpected media type')
        raw=r.read(t.MAX_BYTES+1); need(len(raw)<=t.MAX_BYTES,'Page too large')
        return raw,{'url':url,'received_at':iso(datetime.now(timezone.utc)),'first':r.headers.get('X-TAXII-Date-Added-First'),'last':r.headers.get('X-TAXII-Date-Added-Last'),'etag':r.headers.get('ETag')}

def inspect(raw,m,token,prev_last):
    need(m['url']==request_url(token),'Original filter or token differs')
    dt(m['received_at']); objs,nxt=t.parse(raw)
    # Nonempty pages require usable server date-added headers. Empty terminal page
    # does not invent a timestamp; previous last is retained.
    if objs:
        first,last=dt(m['first']),dt(m['last'])
        need(dt(START)<first<=last,'Invalid date-added bounds or filter ignored')
        need(prev_last is None or dt(prev_last)<=first,'Nonmonotone date-added pages')
        need(last<=dt(m['received_at'])+timedelta(minutes=5),'Server/client clock discrepancy')
        return objs,nxt,m['last']
    need(nxt is None,'Empty continuing page')
    return objs,nxt,prev_last

def init(c):
    c.execute('PRAGMA synchronous=FULL')
    c.executescript('''CREATE TABLE IF NOT EXISTS window(id INTEGER PRIMARY KEY CHECK(id=1), start TEXT NOT NULL, endpoint TEXT NOT NULL, next TEXT, last TEXT, complete INTEGER NOT NULL CHECK(complete IN(0,1)));
    CREATE TABLE IF NOT EXISTS pages(n INTEGER PRIMARY KEY, requested TEXT, next TEXT, last TEXT, raw BLOB NOT NULL, sha TEXT NOT NULL, meta TEXT NOT NULL, count INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS checks(sha TEXT PRIMARY KEY,payload BLOB NOT NULL,valid INTEGER NOT NULL,issues TEXT NOT NULL);''')
    with c: c.execute('INSERT OR IGNORE INTO window VALUES(1,?,?,NULL,NULL,0)',(START,URL))
    need(c.execute('SELECT start,endpoint FROM window').fetchone()==(START,URL),'Different scan configuration')

def verify(c):
    need(c.execute('PRAGMA quick_check').fetchall()==[('ok',)],'SQLite quick_check failed')
    nxt=last=None; complete=False; seen=set(); hashes=set(); num=0
    for n,requested,token,l,raw,h,meta,count in c.execute('SELECT * FROM pages ORDER BY n'):
        num+=1; need(n==num and not complete and requested==nxt and t.sha(raw)==h,'Page chain or hash mismatch')
        objs,nxt,last=inspect(raw,json.loads(meta),requested,last)
        need((nxt,last,len(objs))==(token,l,count),'Page metadata mismatch')
        need(nxt is None or nxt not in seen,'Repeated cursor')
        if nxt is not None: seen.add(nxt)
        complete=nxt is None
        hashes.update(t.sha(t.canon(o)) for o in objs)
    checks=set()
    for h,p,v,issues in c.execute('SELECT * FROM checks'):
        need(t.sha(p)==h and v in (0,1) and isinstance(json.loads(issues),list),'Validation record mismatch'); checks.add(h)
    need(hashes==checks,'Validation coverage mismatch')
    need(c.execute('SELECT next,last,complete FROM window').fetchone()==(nxt,last,int(complete)),'Checkpoint mismatch')

def store(c,raw,m,token,validator=validate):
    with c:
        c.execute('BEGIN IMMEDIATE')
        expected,last,complete=c.execute('SELECT next,last,complete FROM window').fetchone()
        need(not complete and token==expected,'Unexpected checkpoint')
        objs,nxt,last=inspect(raw,m,token,last)
        need(nxt is None or (nxt!=token and c.execute('SELECT 1 FROM pages WHERE next=?',(nxt,)).fetchone() is None),'Repeated next token')
        n=c.execute('SELECT count(*)+1 FROM pages').fetchone()[0]
        for o in objs:
            p=t.canon(o); h=t.sha(p)
            if c.execute('SELECT 1 FROM checks WHERE sha=?',(h,)).fetchone() is None:
                ok,issues=validator(o); c.execute('INSERT INTO checks VALUES(?,?,?,?)',(h,p,int(ok),json.dumps(issues,ensure_ascii=False)))
        c.execute('INSERT INTO pages VALUES(?,?,?,?,?,?,?,?)',(n,token,nxt,last,raw,t.sha(raw),json.dumps(m),len(objs)))
        c.execute('UPDATE window SET next=?,last=?,complete=?',(nxt,last,int(nxt is None)))
    return n,len(objs)

def classification(o,rows,ok,issues):
    if not ok or issues: return 'validation_review'
    if not rows: return 'new_id'
    # Any non-private or unowned version blocks automatic identity reuse.
    if any(tuple(row[2:5])!=(1,'private',False) for row in rows): return 'ownership_review'
    matches=[r for r in rows if t.version_key(r[1])==t.version_key(o)]
    if len(matches)>1: return 'ambiguous_version_review'
    if matches: return 'exact_existing_private' if matches[0][5] else 'same_version_conflict'
    return 'other_version_same_id'

def compare(c):
    import psycopg
    from psycopg.types.json import Jsonb
    pwd=getpass.getpass('PostgreSQL sifresi (postgres, salt okunur): ')
    counts=Counter(); items=[]
    with psycopg.connect(host='127.0.0.1',port=5432,dbname='cti_platformu_vt',user='postgres',password=pwd,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=5000') as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        need(db.execute("SELECT current_database(),current_user,current_setting('port'),current_setting('transaction_read_only')").fetchone()==('cti_platformu_vt','postgres','5432','on'),'Unexpected DB identity')
        need(db.execute("SELECT count(*) FROM pg_tables WHERE schemaname='cti'").fetchone()==(54,),'Expected 54 tables')
        need(db.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'Unexpected platform identity')
        need(db.execute('SELECT id,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()==[(i,1,False,False) for i in range(1,5)],'Sources must remain disabled')
        need(db.execute('SELECT count(*) FROM cti.stix_object_versions').fetchone()==(31799,),'Baseline versions changed; stop for review')
        for h,p,v,issues in c.execute('SELECT * FROM checks ORDER BY sha'):
            o=json.loads(p); oid=o.get('id'); iss=json.loads(issues)
            rows=db.execute('''SELECT v.version_id,v.payload,p.owner_organization_id,p.visibility,p.redistribution_allowed,v.payload=%s FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id) WHERE v.stix_id=%s''',(Jsonb(o),oid)).fetchall() if isinstance(oid,str) else []
            k=classification(o,rows,v,iss); counts[k]+=1; items.append({'sha256':h,'stix_id':oid,'version_key':t.version_key(o),'classification':k})
    return dict(counts),items

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--pages',type=int,default=3); ap.add_argument('--status',action='store_true'); a=ap.parse_args()
    need(1<=a.pages<=10,'Page budget 1..10')
    print('CTI 32.6 | INCREMENTAL CATCH-UP STAGING | NO DB WRITES',flush=True)
    need(PILOT.is_file() and json.loads(PILOT.read_text(encoding='utf-8'))['status']=='local_32_5_network_worker_pilot_verified','32.5 successful report required')
    rate=SPOOL/'mitre_rate_state.sqlite3'; need(rate.is_file(),'Existing shared rate state required')
    STATE.mkdir(exist_ok=True)
    with exclusive(SPOOL/'mitre_rate.lock'),closing(sqlite3.connect(STATE/'catchup.sqlite3',timeout=10)) as c:
        init(c); verify(c); print('ADDED_AFTER:',START,flush=True)
        if not a.status:
            gate=Gate(rate)
            try:
                for _ in range(a.pages):
                    token,_,complete=c.execute('SELECT next,last,complete FROM window').fetchone()
                    if complete: break
                    raw,meta=gate.request(lambda:fetch(token))
                    # Keep last received bytes before parsing, even on rejection. Not a checkpoint.
                    (STATE/'last_response.json').write_bytes(raw)
                    (STATE/'last_response_metadata.json').write_text(json.dumps(meta),encoding='utf-8')
                    n,num=store(c,raw,meta,token); print('PAGE:',n,'OBJECTS:',num,'| committed local checkpoint',flush=True)
            finally: gate.close()
        verify(c)
        pages,total=c.execute('SELECT count(*),coalesce(sum(count),0) FROM pages').fetchone()
        _,last,complete=c.execute('SELECT next,last,complete FROM window').fetchone()
        counts,items=compare(c)
        # This is only a candidate and not a committed synchronization watermark.
        candidate=iso(dt(last)-timedelta(days=1)) if complete and last and dt(last)-timedelta(days=1)>dt(START) else None
        report={'status':'incremental_staging_verified_not_applied','added_after':START,'pages':pages,'received':total,'unique':len(items),'comparison':counts,'scan_complete':bool(complete),'last_server_date_added':last,'candidate_next_query_after_overlap':candidate,'applied_watermark':None,'publication_allowed':False,'items':items}
        tmp=STATE/'report.tmp'; tmp.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8'); tmp.replace(STATE/'report.json')
        print('SUMMARY:',json.dumps({k:v for k,v in report.items() if k!='items'}),flush=True)
        print('DURUM: incremental_staging_verified_not_applied | REPORT:',STATE/'report.json',flush=True)
        print('LIMIT: catch-up since fixed start, not historical coverage or snapshot; no applied cursor, no writes, activation, scheduling or publication.',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,str(e)[:250] if type(e) in (ValueError,RuntimeError) else '',flush=True)
        print('Committed pages retained; no PostgreSQL writes.',flush=True); raise SystemExit(1)
