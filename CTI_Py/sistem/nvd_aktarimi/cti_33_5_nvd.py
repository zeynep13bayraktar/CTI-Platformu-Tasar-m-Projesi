"""NVD enrichment of exact verified CISA snapshot. Local staging only."""
import json, sqlite3, ssl, time, urllib.request, urllib.error, urllib.parse
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from cti_33_1_kev import checked_snapshot, parse, canonical, digest, need, NoRedirect
BASE=Path(__file__).resolve().parent
SNAP=BASE.parent/'CTI_33_1_CISA_KEV'/'state'/'snapshots'/'20261203T121234711356Z_cba9bd5ebbcd'
COMMIT='cba9bd5ebbcdf6e914d9398f08009795aca87dec'
ENDPOINT='https://services.nvd.nist.gov/rest/json/cves/2.0'
LIMIT=64*1024*1024
NOTICE='This product uses data from the NVD API but is not endorsed or certified by the NVD.'

def utc(): return datetime.now(timezone.utc).isoformat()
def stamp(s):
    need(isinstance(s,str),'Missing timestamp')
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    need('T' in s,'Expected datetime')
    return d

def batches(ids):
    ids=sorted(ids)
    return [ids[i:i+100] for i in range(0,len(ids),100)]

def url_for(ids):
    need(0<len(ids)<=100 and len(set(ids))==len(ids),'Invalid batch')
    return ENDPOINT+'?'+urllib.parse.urlencode({'cveIds':','.join(ids),'startIndex':0,'resultsPerPage':100})

def validate(raw, ids):
    x=parse(raw); need(isinstance(x,dict),'Envelope not object')
    need(x.get('format')=='NVD_CVE' and x.get('version')=='2.0','Unexpected NVD envelope')
    stamp(x.get('timestamp'))
    rows=x.get('vulnerabilities'); need(isinstance(rows,list),'Missing vulnerabilities')
    need(type(x.get('startIndex')) is int and x['startIndex']==0,'Unexpected offset')
    need(type(x.get('totalResults')) is int and x['totalResults']==len(rows)<=len(ids),'Incomplete or oversized batch')
    need(type(x.get('resultsPerPage')) is int and len(rows)<=x['resultsPerPage']<=100,'Unexpected page size')
    out={}
    for wrapper in rows:
        need(isinstance(wrapper,dict) and isinstance(wrapper.get('cve'),dict),'Invalid wrapper')
        c=wrapper['cve']; k=c.get('id')
        need(isinstance(k,str) and k in ids and k not in out,'Unexpected or duplicate CVE')
        stamp(c.get('published')); stamp(c.get('lastModified'))
        need(isinstance(c.get('sourceIdentifier'),str),'Missing source identifier')
        for f in ('descriptions','references','weaknesses','configurations','affected'):
            if f in c: need(isinstance(c[f],list),'Invalid '+f)
        if 'metrics' in c: need(isinstance(c['metrics'],dict),'Invalid metrics')
        if 'vulnStatus' in c: need(isinstance(c['vulnStatus'],str),'Invalid status')
        out[k]=wrapper
    return out

def fetch(url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(url,headers={'User-Agent':'CTI-NVD-local-staging/1.0','Accept':'application/json','Accept-Encoding':'identity'})
    with opener.open(req,timeout=60) as r:
        need(r.status==200 and r.geturl()==url,'Unexpected response')
        need(r.headers.get('Content-Encoding','identity').lower()=='identity','Unexpected response encoding')
        raw=r.read(LIMIT+1); need(0<len(raw)<=LIMIT,'Invalid response length')
        return raw,{k:r.headers.get(k) for k in ('Date','Content-Type','ETag','Last-Modified')}

def init(db):
    db.execute('CREATE TABLE IF NOT EXISTS pages (n INTEGER PRIMARY KEY, requested TEXT NOT NULL, url TEXT NOT NULL, raw BLOB NOT NULL, sha256 TEXT NOT NULL, metadata TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)'); db.commit()

def read_page(db,n,ids):
    row=db.execute('SELECT requested,url,raw,sha256,metadata FROM pages WHERE n=?',(n,)).fetchone()
    if row is None: return None
    req,url,raw,sha,meta=row
    need(json.loads(req)==ids and url==url_for(ids) and digest(raw)==sha,'Saved batch integrity mismatch')
    m=json.loads(meta); need(isinstance(m,dict) and m.get('retrieved_at'),'Missing metadata')
    stamp(m['retrieved_at'])
    return validate(raw,ids)

def store(db,n,ids,raw,headers):
    out=validate(raw,ids)
    with db:
        db.execute('INSERT INTO pages VALUES(?,?,?,?,?,?)',(n,canonical(ids).decode(),url_for(ids),raw,digest(raw),canonical({'retrieved_at':utc(),'headers':headers}).decode()))
    return out

def summarize(records, ids, total, completed):
    metrics=Counter(); statuses=Counter()
    for wrapper in records.values():
        c=wrapper['cve']; statuses[c.get('vulnStatus','missing')]+=1
        for name,values in c.get('metrics',{}).items():
            if isinstance(values,list) and values: metrics[name]+=1
    missing=sorted(set(ids)-records.keys()) if completed==total else []
    return {'status': 'nvd_kev_enrichment_staged' if completed==total and not missing else 'nvd_kev_enrichment_missing_review' if completed==total else 'nvd_staging_incomplete', 'cisa_commit':COMMIT,'requested':len(ids),'batches_completed':completed,'batches_total':total,'received':len(records),'missing_review':missing,'metrics_coverage':dict(metrics),'status_counts':dict(statuses),'all_batches_fetched':completed==total,'all_requested_returned':completed==total and not missing,'postgresql_writes':False,'publication_allowed':False,'notice':NOTICE}

def main():
    print('CTI 33.5 | NVD KEV ENRICHMENT | NO DB CONNECTION',flush=True)
    manifest,index=checked_snapshot(SNAP)
    need(manifest['commit']==COMMIT and len(index)==1810,'Expected verified CISA snapshot')
    ids=sorted(index); groups=batches(ids)
    state=BASE/'state'; state.mkdir(exist_ok=True)
    # Separate lock database: released by OS on process exit, independent of committed checkpoints.
    lock=sqlite3.connect(state/'run_lock.sqlite3',timeout=0)
    try:
        lock.execute('BEGIN IMMEDIATE')
        with sqlite3.connect(state/'nvd_kev.sqlite3') as db:
            init(db)
            key=digest(canonical({'commit':COMMIT,'cisa_hash':manifest['sha256']['known_exploited_vulnerabilities.json'],'ids':ids}))
            with db:
                db.execute('INSERT OR IGNORE INTO settings VALUES (?,?)',('input_sha256',key))
            need(db.execute('SELECT v FROM settings WHERE k=?',('input_sha256',)).fetchone()==(key,),'Checkpoint input mismatch')
            need(all(1<=r[0]<=len(groups) for r in db.execute('SELECT n FROM pages')),'Unexpected checkpoint batch')
            records={}; done=0
            for n,group in enumerate(groups,1):
                out=read_page(db,n,group)
                if out is None:
                    # Delay before every network call, including first call after restart. No API key.
                    time.sleep(7)
                    try: raw,headers=fetch(url_for(group))
                    except urllib.error.HTTPError as e:
                        print('HTTP STOP:',e.code,'Retry-After:',e.headers.get('Retry-After','not supplied'),flush=True)
                        break
                    except (urllib.error.URLError,TimeoutError) as e:
                        print('NETWORK STOP:',type(e).__name__,flush=True); break
                    out=store(db,n,group,raw,headers)
                    mode='saved'
                else: mode='verified checkpoint'
                need(not records.keys() & out.keys(),'Cross-batch duplicate')
                records.update(out); done+=1
                print(f'BATCH {n}/{len(groups)} | requested={len(group)} received={len(out)} | {mode}',flush=True)
            summary=summarize(records,ids,len(groups),done)
            report=state/'report.json'; temp=state/'report.tmp'; temp.write_bytes(canonical(summary)+b'\n'); temp.replace(report)
            print('SUMMARY:',json.dumps(summary,ensure_ascii=False),flush=True)
            print('DURUM:',summary['status'],'| REPORT:',report,flush=True)
            print('LIMIT: targeted KEV CVEs only; structural validation, not full NVD JSON schema; no DB, publication, scheduler or global NVD coverage.',flush=True)
            return 0 if summary['all_requested_returned'] else 2
    finally: lock.close()

if __name__=='__main__':
    try: raise SystemExit(main())
    except (ValueError,RuntimeError,sqlite3.Error,OSError,KeyError,TypeError) as e:
        print('STOP:',type(e).__name__,str(e),flush=True); raise SystemExit(1)
