"""Exact-name TCP allowlist, before general HBA rules. Candidate only."""
import re
LIVE_NAMES=['cti_collector_login','cti_validator_login','cti_importer_login']
def build_rules(db,names):
    if not re.fullmatch('[a-z][a-z0-9_]{0,62}',db) or db in ('all','replication','sameuser','samerole','samegroup'):
        raise ValueError('invalid database')
    if len(names)!=3 or len(set(names))!=3 or not all(re.fullmatch('cti_[a-z0-9_]{1,59}',n) for n in names):
        raise ValueError('invalid service names')
    users=','.join(names)
    return (f'# CTI service TCP boundary; must precede broad rules\n'
            f'host {db} {users} 127.0.0.1/32 scram-sha-256\n'
            f'host replication {users} all reject\n'
            f'host all {users} all reject\n')
