"""Stage 9 source metadata only; no service or admin credentials."""
from datetime import datetime
LIMITS={'sources':100,'runs':200,'documents':200}
FIELDS={
 'sources':('id','name','source_type','enabled','fetch_interval_minutes','redistribution_allowed','created_at','last_status'),
 'runs':('id','source_id','source_name','started_at','finished_at','status','fetched_count','processed_count'),
 'documents':('id','source_id','source_name','run_id','published_at','fetched_at')}
STATUSES={'pending','running','completed','partial','failed'}
def count(n): return type(n) is int and 0<=n<=2**53-1
def ident(n): return count(n) and n>0
def stamp(s):
    try: return isinstance(s,str) and datetime.fromisoformat(s).utcoffset() is not None
    except ValueError: return False

def validate_sources(d):
    if not isinstance(d,dict) or set(d)!={'totals',*LIMITS}: raise ValueError('source envelope')
    totals=d['totals']
    if not isinstance(totals,dict) or set(totals)!={'sources','enabled','runs','completed','running','partial_failed','documents'} or not all(count(n) for n in totals.values()): raise ValueError('source totals')
    if totals['enabled']>totals['sources'] or sum(totals[k] for k in ('completed','running','partial_failed'))>totals['runs'] or (not totals['sources'] and (totals['runs'] or totals['documents'])): raise ValueError('source totals inconsistent')
    for k,limit in LIMITS.items():
        rows=d[k]
        if not isinstance(rows,list) or len(rows)!=min(totals[k],limit): raise ValueError('source page length')
        seen=set()
        for row in rows:
            if not isinstance(row,dict) or set(row)!=set(FIELDS[k]) or not ident(row['id']) or row['id'] in seen: raise ValueError('source row shape')
            seen.add(row['id'])
            if k=='sources':
                if not all(isinstance(row[x],str) and row[x].strip() for x in ('name','source_type')) or not all(type(row[x]) is bool for x in ('enabled','redistribution_allowed')) or not stamp(row['created_at']) or (row['fetch_interval_minutes'] is not None and not ident(row['fetch_interval_minutes'])) or (row['last_status'] is not None and row['last_status'] not in STATUSES): raise ValueError('source row')
            else:
                if not ident(row['source_id']) or not isinstance(row['source_name'],str) or not row['source_name'].strip(): raise ValueError('source link')
                if k=='runs':
                    if row['status'] not in STATUSES or not stamp(row['started_at']) or (row['finished_at'] is not None and not stamp(row['finished_at'])) or not all(count(row[x]) for x in ('fetched_count','processed_count')): raise ValueError('run row')
                elif not stamp(row['fetched_at']) or (row['published_at'] is not None and not stamp(row['published_at'])) or (row['run_id'] is not None and not ident(row['run_id'])): raise ValueError('document row')
    return d
