"""Minimal monitoring response; never return arbitrary audit strings."""
from datetime import datetime
import re
ACTIONS=frozenset('iam.privileged.request iam.privileged.approve iam.privileged.revoke iam.role.grant iam.role.revoke iam.membership.add iam.membership.remove stix.object.share stix.object.share.revoke taxii.export.approve taxii.export.revoke marking.clearance.grant marking.clearance.revoke other'.split())
STATUSES=('success','failure','denied','unknown')
ACTORS=('user','service','system','unknown')
COMPONENTS=('collector','validator','importer','taxii')
def integer(n): return type(n) is int and 0<=n<2**53
def timestamp(t):
    if type(t) is not str or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z',t): raise ValueError('Invalid UTC timestamp')
    datetime.fromisoformat(t.replace('Z','+00:00'))
    return t
def shape(d,keys): return type(d) is dict and set(d)==set(keys)
def validate_audit(d,org):
    if d is None:return None
    if not shape(d,('organization_id','counts','recent')) or not integer(org) or org==0 or not integer(d['organization_id']) or d['organization_id']!=org: raise ValueError('Invalid audit scope')
    c=d['counts']; r=d['recent']
    if not shape(c,('total',*STATUSES)) or not all(integer(n) for n in c.values()) or c['total']!=sum(c[k] for k in STATUSES) or type(r) is not list or len(r)!=min(100,c['total']): raise ValueError('Invalid audit counts')
    last=None
    for row in r:
        if not shape(row,('occurred_at','actor_kind','event_status','action')) or row['actor_kind'] not in ACTORS or row['event_status'] not in STATUSES or type(row['action']) is not str or row['action'] not in ACTIONS: raise ValueError('Invalid audit row')
        t=timestamp(row['occurred_at'])
        if last is not None and t>last: raise ValueError('Invalid audit order')
        last=t
    if any(sum(x['event_status']==k for x in r)>c[k] for k in STATUSES): raise ValueError('Inconsistent audit rows')
    return d
def health(org,t):
    if not integer(org) or org==0: raise ValueError('Invalid scope')
    return {'organization_id':org,'checked_at':timestamp(t),'api':'responded','database':'actor_roundtrip_ok',**dict.fromkeys(COMPONENTS,'not_checked')}
