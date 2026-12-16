"""Strict allowlisted aggregate contract; None is authorization denial, never zero."""
CANDIDATES = frozenset('queued validated imported duplicate conflict rejected failed'.split())
CONFLICTS = frozenset('open reviewing resolved rejected'.split())
EVENTS = frozenset(f'{stage}:{event}' for stage, values in {'collect':'queued already_queued','validate':'claimed reclaimed renewed exhausted validated rejected','import':'claimed reclaimed renewed exhausted imported duplicate conflict'}.items() for event in values.split())
LIMIT=2**53-1

def validate_pipeline(data):
    if data is None: return None
    sets={'candidate_status':CANDIDATES,'conflict_status':CONFLICTS,'service_events':EVENTS,'leases':frozenset(('active','expired'))}
    if type(data) is not dict or set(data)!=set(sets): raise ValueError('pipeline shape')
    for field,allowed in sets.items():
        values=data[field]
        if type(values) is not dict or not set(values)<=allowed or (field=='leases' and set(values)!=allowed): raise ValueError('pipeline keys')
        if any(type(n) is not int or not 0<=n<=LIMIT for n in values.values()) or sum(values.values())>LIMIT: raise ValueError('pipeline counts')
    return data
