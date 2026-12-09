"""Download pinned MITRE release bundles, compare with verified TAXII spool. No PostgreSQL."""
import argparse, csv, hashlib, importlib.metadata, json, os, re, sqlite3, tempfile, time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import Request, build_opener
from urllib.error import HTTPError, URLError
from contextlib import closing
import taxii_reference as t

ROOT = Path(__file__).resolve().parent
VERSION = '20.1'
DOMAINS = ('enterprise-attack','mobile-attack','ics-attack')
REPO = 'mitre-attack/attack-stix-data'
API = f'https://api.github.com/repos/{REPO}/commits/master'
CAP = 256*1024*1024

def need(ok,msg): t.need(ok,msg)
def parse(raw):
    def bad(_): raise ValueError('Non-JSON number')
    return json.loads(raw.decode('utf-8-sig'),object_pairs_hook=t.unique_pairs,parse_constant=bad)
def atomic(path, raw):
    temp = path.with_name(path.name+'.part')
    with temp.open('wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(temp,path)
def save(path,obj): atomic(path,json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False).encode('utf-8'))
def fetch(url,cap,accept):
    req=Request(url,headers={'User-Agent':'els-academic-bundle/0.8','Accept':accept,'Accept-Encoding':'identity'})
    # No redirects: preserve exact source URL. Stop on rate limit rather than bypass it.
    for attempt in range(3):
        try:
            with build_opener(t.NoRedirect()).open(req,timeout=120) as r:
                need(r.status==200 and r.geturl()==url,'Unexpected source/status')
                need(r.headers.get('Content-Encoding','identity').lower()=='identity','Unexpected encoding')
                raw=r.read(cap+1)
                need(0<len(raw)<=cap,'Empty or oversized response')
                return raw, {'url':url,'retrieved_at':t.now(),'sha256':t.sha(raw),'bytes':len(raw),'content_type':r.headers.get('Content-Type'),'etag':r.headers.get('ETag')}
        except HTTPError as e:
            if e.code not in (500,502,503,504) or attempt==2 or e.headers.get('Retry-After'): raise
            time.sleep(5*(attempt+1))
        except (URLError,TimeoutError):
            if attempt==2: raise
            time.sleep(5*(attempt+1))

def check_license(raw,meta):
    # Recognition only, not a license decision. Keep original bytes unchanged.
    media=(meta.get('content_type') or '').split(';',1)[0].strip().lower()
    need(media in ('text/plain','application/octet-stream'),'Unexpected license content type: '+media)
    text=raw.decode('utf-8-sig')
    norm=' '.join(text.casefold().split())
    need(text.lstrip().casefold().startswith('license\n') or text.lstrip().casefold().startswith('license\r\n'),'Unexpected license heading')
    need(all(x in norm for x in ('the mitre corporation','royalty-free','copyright designation','commercial purposes','disclaimers')) and re.search(r'©\s*\d{4}\s+the mitre corporation',norm) is not None,'Unexpected license text; retain pending review')

def download(folder):
    folder.mkdir(parents=True,exist_ok=True)
    mp=folder/'download_manifest.json'
    if mp.exists():
        m=parse(mp.read_bytes())
        need(m['release']==VERSION and m['repository']==REPO,'Manifest source mismatch')
    else:
        raw,meta=fetch(API,4*1024*1024,'application/vnd.github+json')
        commit=parse(raw)['sha']; need(re.fullmatch('[0-9a-f]{40}',commit),'Invalid commit SHA')
        atomic(folder/'commit_response.json',raw)
        m={'release':VERSION,'repository':REPO,'commit':commit,'commit_response':meta,'files':{},'publication_allowed':False,'license_review':'pending'}
        save(mp,m)
    commit=m['commit']; need(re.fullmatch('[0-9a-f]{40}',commit),'Invalid saved commit')
    cr=(folder/'commit_response.json').read_bytes()
    need(t.sha(cr)==m['commit_response']['sha256'] and parse(cr)['sha']==commit and m['commit_response']['url']==API,'Commit evidence mismatch')
    print('PINNED COMMIT:',commit,flush=True)
    files={'LICENSE.txt':'LICENSE.txt',**{d+'.json':f'{d}/{d}-{VERSION}.json' for d in DOMAINS}}
    need(set(m['files'])<=set(files),'Unknown saved file')
    for name,rel in files.items():
        url=f'https://raw.githubusercontent.com/{REPO}/{commit}/{rel}'
        path=folder/name
        if name in m['files']:
            meta=m['files'][name]; need(meta['url']==url and path.is_file(),'Saved file missing/source mismatch')
            raw=path.read_bytes(); need(len(raw)==meta['bytes'] and t.sha(raw)==meta['sha256'],'Saved file integrity mismatch: '+name)
            if name=='LICENSE.txt': check_license(raw,meta)
            print('CACHED VERIFIED:',name,flush=True)
        else:
            print('DOWNLOAD:',name,flush=True)
            raw,meta=fetch(url,1024*1024 if name=='LICENSE.txt' else CAP,'application/octet-stream')
            if name=='LICENSE.txt': check_license(raw,meta)
            else: bundle_objects(raw)
            atomic(path,raw); m['files'][name]=meta; save(mp,m)
            print('SAVED:',name,len(raw),'bytes',flush=True)
    return m

def bundle_objects(raw):
    b=parse(raw)
    need(isinstance(b,dict) and b.get('type')=='bundle' and isinstance(b.get('id'),str) and b['id'].startswith('bundle--'),'Not a STIX bundle')
    objs=b.get('objects'); need(isinstance(objs,list) and bool(objs) and all(isinstance(o,dict) for o in objs),'Invalid bundle objects')
    return b,objs

def old_records(path):
    need(path.is_file(),'Existing TAXII spool not found: '+str(path))
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=10)) as c:
        c.execute('PRAGMA query_only=ON'); c.execute('BEGIN')
        need(c.execute('SELECT endpoint,collection,page_limit FROM scan').fetchall()==[(t.API,t.COLLECTION,t.LIMIT)],'Unexpected TAXII source')
        t.verify(c)
        need(c.execute('SELECT count(*) FROM objects WHERE NOT EXISTS (SELECT 1 FROM occurrences WHERE occurrences.sha256=objects.sha256)').fetchone()[0]==0,'Unreferenced spool objects')
        state=c.execute('SELECT complete FROM scan').fetchone()[0]
        pages,received=c.execute('SELECT count(*),coalesce(sum(item_count),0) FROM pages').fetchone()
        rows={}
        for h,p,oid,v,typ,valid,errors,warnings in c.execute('SELECT sha256,payload,stix_id,version_key,object_type,valid,errors,warnings FROM objects'):
            need(valid in (0,1) and t.canon(parse(p))==p,'Invalid saved metadata/canonical payload')
            need(isinstance(json.loads(errors),list) and isinstance(json.loads(warnings),list),'Invalid saved validation record')
            rows[h]=(oid,v,typ,valid,errors,warnings)
        need(pages>=256 and received>=25600 and len(rows)>=25600,'Expected existing 256 pages / 25600 unique content not found')
    print('TAXII VERIFIED:',pages,'pages',received,'received',len(rows),'unique; complete:',bool(state),flush=True)
    return rows,{'pages':pages,'received':received,'unique':len(rows),'complete':bool(state)}

def classify(new,old):
    oldkeys=defaultdict(set); oldids=set()
    for h,(oid,v,*_) in old.items():
        if oid: oldkeys[oid,v].add(h); oldids.add(oid)
    groups=Counter(); statuses={}
    for h,(oid,v,*_) in new.items():
        s='exact_content' if h in old else 'same_version_different_content' if oid and (oid,v) in oldkeys else 'other_version_same_id' if oid and oid in oldids else 'new_id' if oid else 'missing_id'
        statuses[h]=s; groups[s]+=1
    return statuses,dict(groups)

def compare(folder,m,old,oldstate,validator=t.validate,validator_version=None):
    vv=validator_version or importlib.metadata.version('stix2-validator')
    records={}; origins=defaultdict(set); counts={}; occurrences=[]
    with closing(sqlite3.connect(folder/'validation_cache.sqlite3')) as c:
        c.execute('CREATE TABLE IF NOT EXISTS validation (hash TEXT, validator_version TEXT, valid INTEGER, errors TEXT, warnings TEXT, PRIMARY KEY(hash,validator_version))'); c.commit()
        for domain in DOMAINS:
            raw=(folder/(domain+'.json')).read_bytes(); need(t.sha(raw)==m['files'][domain+'.json']['sha256'],'Bundle changed during comparison')
            b,objs=bundle_objects(raw); seen=set(); types=Counter(); new_checks=0; reused=0; invalid=0; warned=0
            for i,o in enumerate(objs):
                p=t.canon(o); h=t.sha(p); oid=t.strfield(o,'id'); v=t.version_key(o); typ=t.strfield(o,'type')
                if h not in records:
                    # Prior TAXII validation is evidence, not a fresh check. Freshly validate every bundle hash once with this validator version.
                    cached=c.execute('SELECT valid,errors,warnings FROM validation WHERE hash=? AND validator_version=?',(h,vv)).fetchone()
                    if cached is None:
                        cached=validator(p); need(cached[0] in (0,1),'Unexpected validation result')
                        with c: c.execute('INSERT INTO validation VALUES(?,?,?,?,?)',(h,vv,*cached))
                        new_checks+=1
                    else: reused+=1
                    records[h]=(oid,v,typ,*cached)
                else: reused+=1
                origins[h].add(domain); seen.add(h); types[typ or '@missing']+=1
                valid,errors,warnings=records[h][3:]; invalid+=not bool(valid); warned+=bool(json.loads(warnings))
                occurrences.append((domain,i,h))
                if (i+1)%500==0: print('VALIDATION:',domain,i+1,'/',len(objs),flush=True)
            counts[domain]={'bundle_id':b['id'],'occurrences':len(objs),'unique':len(seen),'valid_unique':sum(records[h][3] for h in seen),'invalid_occurrences':invalid,'warning_occurrences':warned,'new_validation_checks':new_checks,'reused_checks':reused,'types':dict(types)}
            print('BUNDLE:',domain,counts[domain],flush=True)
    status,stats=classify(records,old)
    allkeys=defaultdict(set)
    for h,(oid,v,*_) in (old|records).items():
        if oid: allkeys[oid,v].add(h)
    conflicts={k:hs for k,hs in allkeys.items() if len(hs)>1}
    def csvfile(name,header,rows):
        path=folder/name; temp=path.with_suffix('.csv.part')
        with temp.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f); w.writerow(header); w.writerows(rows)
        os.replace(temp,path)
    csvfile('comparison.csv',['sha256','stix_id','version_key','type','domains','taxii_present','bundle_present','comparison','valid','errors','warnings','validation_origin','version_conflict_candidate'],((h,oid,v,typ,';'.join(sorted(origins[h])),int(h in old),int(h in records),status.get(h,'taxii_only'),valid,err,warn,'bundle_current_validator_or_cache' if h in records else 'prior_taxii_validation',int((oid,v) in conflicts)) for h,(oid,v,typ,valid,err,warn) in sorted((old|records).items())))
    csvfile('bundle_occurrences.csv',['domain','zero_based_index','sha256'],occurrences)
    csvfile('version_conflict_candidates.csv',['stix_id','version_key','sha256'],((oid,v,h) for (oid,v),hs in sorted(conflicts.items()) for h in sorted(hs)))
    summary={'release':VERSION,'commit':m['commit'],'validator_version':vv,'taxii':oldstate,'domains':counts,'bundle_unique':len(records),'bundle_valid_unique':sum(x[3] for x in records.values()),'bundle_invalid_unique':sum(not x[3] for x in records.values()),'bundle_warning_unique':sum(bool(json.loads(x[5])) for x in records.values()),'bundle_vs_taxii':stats,'taxii_only':len(old.keys()-records.keys()),'union_unique_content':len(old.keys()|records.keys()),'version_conflict_candidate_keys':len(conflicts),'status':'comparison_complete_not_imported','publication_allowed':False,'limits':['TAXII scan may be incomplete and is not a snapshot','Same version different content is a candidate, not adjudicated','Other version does not imply newer','Validation is not truth or license approval']}
    save(folder/'summary.json',summary)
    print('SUMMARY:',json.dumps(summary,ensure_ascii=False),flush=True)
    return summary

def selftest():
    a={'type':'attack-pattern','id':'attack-pattern--a','modified':'2026-01-01T00:00:00.000Z'}
    b=dict(a,name='other'); d=dict(a,modified='2026-02-01T00:00:00Z'); e=dict(a,id='attack-pattern--b'); f=dict(a,id='attack-pattern--c')
    def rec(o): return (t.strfield(o,'id'),t.version_key(o),o['type'],1,'[]','[]')
    def h(o): return t.sha(t.canon(o))
    old={h(a):rec(a),h(f):rec(f)}
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp); m={'commit':'a'*40,'files':{}}
        for domain,objs in zip(DOMAINS,([a,b,d,e],[a,e],[e])):
            raw=t.canon({'type':'bundle','id':'bundle--test','objects':objs}); (p/(domain+'.json')).write_bytes(raw); m['files'][domain+'.json']={'sha256':t.sha(raw)}
        s=compare(p,m,old,{},lambda p:(1,'[]','[]'),'synthetic')
        need(s['bundle_unique']==4 and s['union_unique_content']==5 and s['taxii_only']==1 and s['version_conflict_candidate_keys']==1,'Comparison failed')
        need(s['bundle_vs_taxii']=={'exact_content':1,'same_version_different_content':1,'other_version_same_id':1,'new_id':1},'Categories failed')
        s2=compare(p,m,old,{},lambda p:(_ for _ in ()).throw(RuntimeError('Unexpected revalidation')),'synthetic')
        need(s2['bundle_unique']==4,'Resume failed')
        (p/(DOMAINS[0]+'.json')).write_bytes(b'bad')
        try: compare(p,m,old,{},validator_version='synthetic')
        except ValueError: pass
        else: raise AssertionError('Tamper not detected')
    print('SELF TEST PASSED: exact / new ID / other version / conflict / cross-domain duplicate / cache / tamper')

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--self-test',action='store_true'); args=ap.parse_args()
    if args.self_test: selftest(); return
    print('CTI 30.8 | PINNED STIX BUNDLES | NO POSTGRESQL WRITES',flush=True)
    path=ROOT.parent/'CTI_30_7_MITRE_Toplayici'/'spool'/'enterprise_initial.sqlite3'
    old,state=old_records(path)
    folder=ROOT/'evidence'/('attack-'+VERSION)
    # Refuse simultaneous runs. A stale lock after abnormal termination requires manual inspection.
    folder.mkdir(parents=True,exist_ok=True); lock=folder/'running.lock'
    with lock.open('x',encoding='utf-8') as f: f.write(str(os.getpid()))
    try:
        save(folder/'run_status.json',{'status':'running','started_at':t.now()})
        m=download(folder); compare(folder,m,old,state)
        save(folder/'run_status.json',{'status':'comparison_complete_not_imported','finished_at':t.now()})
        print('DONE: comparison only; no PostgreSQL writes, source registration, license approval or publication. REPORT:',folder/'summary.json')
    finally: lock.unlink()
if __name__=='__main__':
    try: main()
    except KeyboardInterrupt: print('STOP: interrupted; completed downloads and validation cache retained'); raise SystemExit(130)
    except Exception as e: print('STOP:',type(e).__name__,str(e)[:400]); raise SystemExit(1)
