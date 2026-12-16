"""Bounded, local-only pilot worker. Credentials delivered over stdin, never logged."""
import argparse, json, sys, hashlib, tempfile
from collections import Counter
from pathlib import Path
from importlib.metadata import version


def require(ok, msg):
    if not ok: raise RuntimeError(msg)

def validate(payload):
    from stix2validator import validate_file, ValidationOptions
    require(version('stix2-validator')=='3.3.2','validator_version_mismatch')
    with tempfile.TemporaryDirectory() as t:
        f=Path(t)/'item.json'; f.write_text(json.dumps(payload,ensure_ascii=False),encoding='utf-8')
        result=validate_file(str(f),ValidationOptions(version='2.1'))
    issues=[{'severity':s,'message':str(x)} for s,attr in [('error','errors'),('warning','warnings')] for x in (getattr(result,attr,None) or [])]
    if not result.is_valid and not issues: issues=[{'severity':'error','message':'STIX validator rejected object'}]
    return bool(result.is_valid),issues

def run(c,stage,limit,raw=None,check=None,wrap=lambda x:x):
    def call(q,args=()): return c.execute(q,args).fetchone()[0]
    if stage=='collect':
        require(isinstance(raw,str) and hashlib.sha256(raw.encode('utf-8')).hexdigest()==check,'page_hash_mismatch')
        n=len(json.loads(raw)['objects']); require(1<=n<=100,'page_size')
        r=call('SELECT cti.v2_collect_taxii_page(%s)',(raw,))
        require(r['status'] in ('queued','already_queued') and r['sha256']==check and r['count']==n,'collect_result_mismatch')
        return {'status':r['status'],'document_id':r['document_id'],'run_id':r['run_id'],'count':n}
    counts=Counter(); stop='item_budget'
    for _ in range(limit):
        batch=call('SELECT cti.v2_claim_validation(%s,%s)' if stage=='validate' else 'SELECT cti.v2_claim_import(%s,%s)',(1,300))
        require(isinstance(batch,list) and len(batch)<=1,'unexpected_claim_response')
        if not batch: stop='no_claimable_work'; break
        w=batch[0]
        if stage=='validate':
            ok,issues=validate(w['payload']); r=call('SELECT cti.v2_finish_validation(%s,%s,%s,%s,%s)',(w['item_id'],w['token'],wrap(w['payload']),ok,wrap(issues)))
            require(r['status']==('validated' if ok and not issues else 'rejected'),'validation_status_mismatch')
        else:
            r=call('SELECT cti.v2_finish_import(%s,%s)',(w['item_id'],w['token']))
            require(r['status'] in ('imported','duplicate','conflict'),'import_status_mismatch')
        counts[r['status']]+=1
    return {'status':stop,'processed':sum(counts.values()),'counts':dict(counts)}
