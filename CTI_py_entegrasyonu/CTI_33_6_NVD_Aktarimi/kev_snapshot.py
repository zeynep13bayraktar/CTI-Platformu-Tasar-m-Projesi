"""Read-only CISA KEV snapshot staging. No PostgreSQL or publication."""
import hashlib
import json
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, date
from pathlib import Path

BASE = Path(__file__).resolve().parent
STATE = BASE / 'state'
API = 'https://api.github.com/repos/cisagov/kev-data/commits/develop'
RAW = 'https://raw.githubusercontent.com/cisagov/kev-data/'
FILES = ('known_exploited_vulnerabilities.json', 'known_exploited_vulnerabilities_schema.json', 'LICENSE')
MAX = 16 * 1024 * 1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def need(ok, message):
    if not ok:
        raise ValueError(message)

def unique_pairs(pairs):
    obj = {}
    for key, val in pairs:
        need(key not in obj, 'Duplicate JSON key')
        obj[key] = val
    return obj

def no_constant(value):
    raise ValueError('Non-finite JSON number')

def parse(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs, parse_constant=no_constant)

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def get(url, limit=MAX):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    for attempt in range(2):
        try:
            req = urllib.request.Request(url, headers={'User-Agent':'CTI-KEV-local-staging/1.0','Accept':'application/json, text/plain, */*','Accept-Encoding':'identity'})
            with opener.open(req, timeout=30) as res:
                need(res.status == 200 and res.geturl() == url, 'Unexpected HTTP response')
                need(res.headers.get('Content-Encoding', 'identity').lower() == 'identity', 'Unexpected encoding')
                raw = res.read(limit + 1)
                need(0 < len(raw) <= limit, 'Response size outside limit')
                return raw, {k:res.headers.get(k) for k in ('Date','ETag','Last-Modified','Content-Type')}
        except urllib.error.HTTPError as e:
            if e.code not in (502,503,504) or attempt: raise
        except (urllib.error.URLError, TimeoutError):
            if attempt: raise
        time.sleep(3)
    raise RuntimeError('Download failed')

def schema_refs(node):
    if isinstance(node, dict):
        for key, val in node.items():
            if key in ('$ref', '$dynamicRef', '$recursiveRef'):
                need(isinstance(val,str) and val.startswith('#/'), 'External or unsupported schema reference')
            # Do not allow a nested schema base URI to change local reference resolution.
            if key in ('$id','id'):
                raise ValueError('Unexpected schema identifier')
            schema_refs(val)
    elif isinstance(node, list):
        for val in node: schema_refs(val)

def day(value):
    need(isinstance(value,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', value) is not None, 'Invalid date shape')
    return date.fromisoformat(value)

def validate(catalog, schema):
    from jsonschema import Draft7Validator, FormatChecker
    need(isinstance(schema,dict) and schema.get('$schema') == 'http://json-schema.org/draft-07/schema#', 'Unexpected official schema dialect')
    schema_refs(schema)
    Draft7Validator.check_schema(schema)
    Draft7Validator(schema, format_checker=FormatChecker()).validate(catalog)
    need(isinstance(catalog,dict) and isinstance(catalog.get('catalogVersion'),str) and bool(catalog['catalogVersion'].strip()), 'Missing catalog version')
    released = datetime.fromisoformat(catalog['dateReleased'].replace('Z','+00:00'))
    need(released.tzinfo is not None, 'Release timestamp lacks offset')
    rows = catalog['vulnerabilities']
    need(type(catalog['count']) is int and catalog['count'] == len(rows) and len(rows)>0, 'Catalog count mismatch or empty')
    index = {}
    for row in rows:
        cve = row['cveID']
        need(re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',cve) is not None and cve not in index, 'Invalid or duplicate CVE ID')
        for key in ('vendorProject','product','vulnerabilityName','shortDescription','requiredAction'):
            need(isinstance(row[key],str) and bool(row[key].strip()), 'Missing required text: '+key)
        day(row['dateAdded']); day(row['dueDate'])
        index[cve] = digest(canonical(row))
    return index

def difference(old, new):
    return {'added':sorted(new.keys()-old.keys()), 'changed':sorted(k for k in new.keys() & old.keys() if new[k]!=old[k]), 'missing_review':sorted(old.keys()-new.keys()), 'unchanged':sum(new[k]==old[k] for k in new.keys() & old.keys())}

def checked_snapshot(path):
    manifest = parse((path/'manifest.json').read_bytes())
    need(manifest['source_repository']=='cisagov/kev-data' and re.fullmatch('[0-9a-f]{40}',manifest['commit']) is not None, 'Wrong snapshot identity')
    for name in (*FILES,'commit_response.json','record_hashes.json','changes.json'):
        need(digest((path/name).read_bytes())==manifest['sha256'][name], 'Saved snapshot hash mismatch: '+name)
    index = validate(parse((path/FILES[0]).read_bytes()),parse((path/FILES[1]).read_bytes()))
    need(index == parse((path/'record_hashes.json').read_bytes()), 'Saved index mismatch')
    return manifest,index

def write_json(path,obj):
    path.write_bytes(canonical(obj)+b'\n')

def main():
    print('CTI 33.1 | CISA KEV SNAPSHOT | NO DB CONNECTION',flush=True)
    STATE.mkdir(exist_ok=True)
    snapshots=STATE/'snapshots'; snapshots.mkdir(exist_ok=True)
    prior=sorted(p for p in snapshots.iterdir() if p.is_dir() and not p.name.startswith('.'))
    old={}
    if prior:
        prev,old=checked_snapshot(prior[-1])
        print('OK: previous snapshot integrity',flush=True)
    print('Fetching official CISA GitHub mirror commit...',flush=True)
    commit_raw, commit_meta = get(API, 2*1024*1024)
    commit=parse(commit_raw)['sha']; need(isinstance(commit,str) and re.fullmatch('[0-9a-f]{40}',commit) is not None,'Invalid commit SHA')
    print('COMMIT:',commit,flush=True)
    blobs={}; metadata={}
    for name in FILES:
        url=RAW+commit+'/'+name
        blobs[name],headers=get(url)
        metadata[name]={'url':url,'headers':headers}
        print('OK: downloaded',name,flush=True)
    license_text=blobs['LICENSE'].decode('utf-8').lower()
    need('cc0' in license_text and 'creative commons' in license_text, 'Expected CC0 license evidence missing')
    catalog=parse(blobs[FILES[0]]); schema=parse(blobs[FILES[1]])
    index=validate(catalog,schema)
    print('OK: schema, CVE uniqueness, count and dates',flush=True)
    changes=difference(old,index)
    if prior:
        need(datetime.fromisoformat(catalog['dateReleased'].replace('Z','+00:00')) >= datetime.fromisoformat(prev['dateReleased'].replace('Z','+00:00')), 'Catalog release moved backwards; manual review')
    summary={'status':'cisa_kev_snapshot_verified_not_applied','commit':commit,'catalogVersion':catalog['catalogVersion'],'dateReleased':catalog['dateReleased'],'count':len(index),'first_snapshot':not bool(prior),'added':len(changes['added']),'changed':len(changes['changed']),'missing_review':len(changes['missing_review']),'unchanged':changes['unchanged'],'postgresql_writes':False,'publication_allowed':False}
    name=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'_'+commit[:12]
    with tempfile.TemporaryDirectory(prefix='.pending_',dir=snapshots) as td:
        tmp=Path(td)
        for fn,raw in blobs.items(): (tmp/fn).write_bytes(raw)
        (tmp/'commit_response.json').write_bytes(commit_raw)
        write_json(tmp/'record_hashes.json',index); write_json(tmp/'changes.json',changes)
        manifest={**summary,'source_repository':'cisagov/kev-data','commit_url':API,'commit_response_headers':commit_meta,'downloads':metadata,'sha256':{fn:digest((tmp/fn).read_bytes()) for fn in (*FILES,'commit_response.json','record_hashes.json','changes.json')}}
        write_json(tmp/'manifest.json',manifest)
        checked_snapshot(tmp)
        # Rename only after validation; the original temporary path is then absent.
        dest=snapshots/name
        tmp.rename(dest)
    print('SUMMARY:',json.dumps(summary,ensure_ascii=False),flush=True)
    print('DURUM: cisa_kev_snapshot_verified_not_applied | REPORT:',dest/'manifest.json',flush=True)
    print('LIMIT: HTTPS mirror snapshot, not a signed source proof; no STIX mapping, DB writes, scheduling or publication.',flush=True)

if __name__=='__main__':
    try: main()
    except Exception as e:
        print('DURUM: incomplete | STOP:',type(e).__name__,str(e)[:300],flush=True)
        raise SystemExit(1)
