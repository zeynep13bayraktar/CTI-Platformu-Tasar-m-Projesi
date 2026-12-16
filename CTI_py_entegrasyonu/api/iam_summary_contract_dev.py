"""Aggregate-only, no identity or record details."""
SECTIONS={'membership': ['primary_accounts', 'active_primary_accounts', 'memberships', 'effective_memberships'], 'groups': ['groups', 'enabled_groups', 'group_memberships', 'group_roles'], 'catalog': ['built_in_roles', 'active_custom_roles', 'retired_custom_roles', 'permission_links'], 'assignments': ['direct_assignments', 'privileged_assignment_rows'], 'clearances': ['clearance_rows', 'in_time_window'], 'restrictions': ['policies', 'enabled_restrictions', 'authorized_member_rows']}
MAX=2**53-1
def validate_summary(d,org):
    if d is None: return None
    def count(x): return type(x) is int and 0<=x<=MAX
    if type(d) is not dict or set(d)!={'organization_id',*SECTIONS} or not count(org) or not count(d['organization_id']) or d['organization_id']!=org or org<=0: raise ValueError('Invalid scope')
    if all(d[k] is None for k in SECTIONS): raise ValueError('No authorized section')
    for k,keys in SECTIONS.items():
        v=d[k]
        if v is not None and (type(v) is not dict or set(v)!=set(keys) or not all(count(n) for n in v.values())): raise ValueError('Invalid counts')
    for k,lo,hi in [('membership','active_primary_accounts','primary_accounts'),('membership','effective_memberships','memberships'),('groups','enabled_groups','groups'),('assignments','privileged_assignment_rows','direct_assignments'),('clearances','in_time_window','clearance_rows'),('restrictions','enabled_restrictions','policies')]:
        if d[k] is not None and d[k][lo]>d[k][hi]: raise ValueError('Inconsistent counts')
    return d
