"""Strict metadata envelope; no external export or remote credentials."""
from datetime import datetime
from uuid import UUID

def integer(x): return type(x) is int and 0 <= x <= 2**53-1
def ident(x): return integer(x) and x>0
def uuid(x):
    try: return isinstance(x,str) and str(UUID(x))==x
    except (ValueError,TypeError,AttributeError): return False
def stamp(x):
    try: return isinstance(x,str) and datetime.fromisoformat(x).utcoffset() is not None
    except ValueError: return False
def text(x): return isinstance(x,str) and bool(x.strip())
def shape(x,keys): return isinstance(x,dict) and set(x)==set(keys.split())
EMPTY={'totals':{'collections':0,'memberships':0},'collections':[],'memberships':[]}
def validate_catalog(d):
    if not shape(d,'totals collections memberships') or not shape(d['totals'],'collections memberships') or not all(integer(x) for x in d['totals'].values()): raise ValueError('catalog envelope')
    t=d['totals']; c=d['collections']; m=d['memberships']
    if not t['collections'] and t['memberships']: raise ValueError('orphan totals')
    if not isinstance(c,list) or not isinstance(m,list) or len(c)!=min(t['collections'],100) or len(m)!=min(t['memberships'],200): raise ValueError('catalog limits')
    seen=set()
    for r in c:
        if not shape(r,'id title owner_organization_id created_at visible_memberships') or not uuid(r['id']) or not text(r['title']) or not ident(r['owner_organization_id']) or not stamp(r['created_at']) or not integer(r['visible_memberships']) or r['id'] in seen: raise ValueError('collection row')
        seen.add(r['id'])
    if sum(x['visible_memberships'] for x in c)>t['memberships'] or (len(c)==t['collections'] and sum(x['visible_memberships'] for x in c)!=t['memberships']): raise ValueError('membership counts')
    seen=set(); cmap={x['id']:x['title'] for x in c}
    for r in m:
        if not shape(r,'id collection_id collection_title version_id stix_id object_type date_added') or not ident(r['id']) or not uuid(r['collection_id']) or not text(r['collection_title']) or not ident(r['version_id']) or not text(r['object_type']) or not isinstance(r['stix_id'],str) or not r['stix_id'].startswith(r['object_type']+'--') or not uuid(r['stix_id'].split('--',1)[1]) or not stamp(r['date_added']) or r['id'] in seen: raise ValueError('membership row')
        if (r['collection_id'] in cmap and cmap[r['collection_id']]!=r['collection_title']) or (len(c)==t['collections'] and r['collection_id'] not in cmap): raise ValueError('collection link')
        seen.add(r['id'])
    return d
