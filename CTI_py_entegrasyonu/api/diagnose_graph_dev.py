"""Read-only Stage 7 graph diagnostics. Local dev DB, no server changes."""
import getpass
import time
import warnings
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
from api.stix_graph_mitre_dev import GRAPH_SQL, graph, MAX_ID
from api.stix_search_actor_dev import search_versions

# Only the candidate discovery changes. Latest visible relationship selection,
# payload validation, both endpoint visibility checks and limit remain unchanged.
OLD = ''' SELECT DISTINCT r.stix_id FROM cti.stix_object_versions r CROSS JOIN center c
 WHERE r.object_type='relationship' AND
 (r.payload @> jsonb_build_object('source_ref',c.stix_id) OR
  r.payload @> jsonb_build_object('target_ref',c.stix_id))'''
NEW = ''' SELECT DISTINCT r.stix_id FROM center c
 JOIN cti.relationship_index i ON (i.source_ref=c.stix_id OR i.target_ref=c.stix_id)
 JOIN cti.stix_object_versions r ON r.version_id=i.version_id
 WHERE r.object_type='relationship' AND
 (r.payload @> jsonb_build_object('source_ref',c.stix_id) OR
  r.payload @> jsonb_build_object('target_ref',c.stix_id))'''

def indexed_sql(original):
    if original.count(OLD)!=1:
        raise RuntimeError('unexpected_graph_sql_version')
    return original.replace(OLD,NEW,1)

class IndexedConnection:
    """Diagnostic adapter: changes only this known read-only statement."""
    def __init__(self,conn): self.conn=conn
    def execute(self,sql,params):
        if sql!=GRAPH_SQL: raise RuntimeError('unexpected_query')
        return self.conn.execute(indexed_sql(sql),params)


def measure(principal,label,operation):
    started=time.monotonic(); reported=False
    try:
        with actor_connection(principal) as conn:
            try:
                result=operation(conn)
            except Exception as exc:
                code=getattr(exc,'sqlstate',None)
                if not isinstance(code,str) or len(code)!=5 or not code.isalnum(): code='none'
                print(f'{label} FAIL - {type(exc).__name__}; SQLSTATE={code}; seconds={time.monotonic()-started:.2f}',flush=True)
                reported=True
                # Let the context roll back a failed statement. No results are returned.
                raise
        print(f'{label} PASS - seconds={time.monotonic()-started:.2f}',flush=True)
        return True,result
    except Exception as exc:
        if not reported: print(f'{label} FAIL - {type(exc).__name__}; connection/identity stage; seconds={time.monotonic()-started:.2f}',flush=True)
        return False,None


def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    indexed_sql(GRAPH_SQL) # exact original version guard
    password=getpass.getpass('APPLICATION password for demo@example.invalid: ')
    try: principal=authenticate('demo@example.invalid',password)
    finally: del password
    if principal.user_id!=1 or principal.organization_id!=1 or principal.db_role!='cti_api_demo_login':
        raise RuntimeError('unexpected_demo_principal')
    print('AUTH PASS - demo actor verified')
    raw=input('Center version_id (Enter = first visible intrusion-set): ').strip()
    if raw:
        if not raw.isascii() or not raw.isdecimal() or len(raw)>16 or not 1<=int(raw)<=MAX_ID: raise RuntimeError('invalid_version_id')
        vid=int(raw)
    else:
        ok,found=measure(principal,'FIND_CENTER',lambda conn:search_versions(conn,'','intrusion-set',1))
        if not ok or not found.items: raise RuntimeError('no_visible_center_check_gate')
        vid=found.items[0].version_id
    def precheck(conn):
        return conn.execute('''SELECT current_database(),current_setting('port'),cti.v2_actor_id(),
        current_setting('statement_timeout'),current_setting('lock_timeout'),
        row_security_active('cti.stix_object_versions'::regclass),
        row_security_active('cti.relationship_index'::regclass),
        EXISTS (SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)''',(vid,)).fetchone()
    ok,row=measure(principal,'PRECHECK',precheck)
    if not ok or not row: raise RuntimeError('precheck_failed')
    db,port,actor,timeout,lock_timeout,rls,index_rls,visible=row
    print(f'ENV database={db}; port={port}; actor={actor}; statement_timeout={timeout}; lock_timeout={lock_timeout}; RLS={rls}; index_RLS={index_rls}; center={vid}; visible={visible}',flush=True)
    if (db,port,actor,rls,index_rls)!=('cti_api_dev','55432',1,True,True): raise RuntimeError('environment_guard_failed')
    if not visible: raise RuntimeError('center_not_visible_check_gate_or_id')
    print('Running original graph query (existing 30s SQL timeout)...',flush=True)
    old_ok,old=measure(principal,'ORIGINAL',lambda conn:graph(conn,vid,20))
    print('Running indexed candidate query (same actor and timeouts)...',flush=True)
    new_ok,new=measure(principal,'INDEXED',lambda conn:graph(IndexedConnection(conn),vid,20))
    for label,ok,result in [('ORIGINAL',old_ok,old),('INDEXED',new_ok,new)]:
        if ok:
            print(f'{label} RESULT - center_visible={result is not None}; edges={len(result["edges"]) if result else 0}; truncated={result["truncated"] if result else False}')
    if old_ok and new_ok: print('COMPARISON - equal='+str(old==new))
    elif new_ok: print('COMPARISON - original failed; indexed result not yet proven equivalent')
    else: print('COMPARISON - indexed candidate failed; do not deploy')
    print('STAGE 7 GRAPH DIAGNOSTICS COMPLETE - READ ONLY; NOT AN ACCEPTANCE TEST')

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('DIAGNOSTIC STOP:',type(exc).__name__,str(exc) if type(exc) is RuntimeError and str(exc) in {'unexpected_graph_sql_version','unexpected_demo_principal','invalid_version_id','no_visible_center_check_gate','precheck_failed','environment_guard_failed','center_not_visible_check_gate_or_id'} else '')
        raise SystemExit(1) from None
