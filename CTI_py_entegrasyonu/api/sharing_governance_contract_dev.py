"""Strict aggregate-only response; SQL NULL represents no governance permission."""
SHARING=('policies','private','organization','shared','public','redistribution_allowed','embargoed','object_grants','read_grants_in_window','redistribution_grants_in_window','collection_permissions')
APPROVALS=('decisions','pending','approved','denied','revoked','approved_in_window')
MAX=2**53-1

def validate_summary(data,organization_id):
    if data is None: return None
    def shape(d,keys): return type(d) is dict and set(d)==set(keys)
    def count(n): return type(n) is int and 0<=n<=MAX
    def block(d,keys):
        if not shape(d,keys) or not all(count(v) for v in d.values()): raise ValueError('Invalid summary counts')
    if not shape(data,('organization_id','sharing','approvals')) or not count(data['organization_id']) or data['organization_id']<=0 or data['organization_id']!=organization_id: raise ValueError('Invalid summary scope')
    s,a=data['sharing'],data['approvals']
    if s is None and a is None: raise ValueError('Empty authorization')
    if s is not None:
        block(s,SHARING)
        if sum(s[k] for k in ('private','organization','shared','public'))!=s['policies'] or max(s['redistribution_allowed'],s['embargoed'])>s['policies'] or not s['redistribution_grants_in_window']<=s['read_grants_in_window']<=s['object_grants']: raise ValueError('Inconsistent policy totals')
    if a is not None:
        block(a,APPROVALS)
        if sum(a[k] for k in ('pending','approved','denied','revoked'))!=a['decisions'] or a['approved_in_window']>a['approved']: raise ValueError('Inconsistent approval totals')
    return data
