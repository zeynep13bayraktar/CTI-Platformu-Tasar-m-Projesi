"""One-time LOCAL platform owner registration; no role grants, ingestion or publication."""
from __future__ import annotations
import getpass
import uuid
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

DB = 'cti_platformu_vt'
OLD_NAME = 'MITRE ATT&CK TAXII'
NEW_NAME = 'MITRE ATT&CK TAXII - Platform'
URL = 'https://attack-taxii.mitre.org/api/v21/'
TERMS = 'https://attack.mitre.org/resources/terms-of-use/'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def inspect(c):
    identity = c.execute('''SELECT current_database() AS db, session_user AS actor,
      (SELECT rolsuper FROM pg_roles WHERE rolname=session_user) AS admin,
      current_setting('server_version_num')::integer AS version,
      (SELECT count(*) FROM pg_tables WHERE schemaname='cti') AS tables''').fetchone()
    need(identity['db'] == DB and identity['admin'] and identity['version']//10000 == 18
         and identity['tables'] == 51, 'Expected local v2 database and administrator')
    counts = c.execute('''SELECT (SELECT count(*) FROM cti.organizations) AS orgs,
      (SELECT count(*) FROM cti.users) AS users,
      (SELECT count(*) FROM cti.v2_db_actor_bindings) AS bindings,
      (SELECT count(*) FROM cti.v2_common_intel_approvals) AS approvals''').fetchone()
    need(all(x == 0 for x in counts.values()), 'Initial empty organization/account/approval state changed; stop')
    sources = c.execute('''SELECT id, name, source_type, base_url, owner_organization_id,
      enabled, redistribution_allowed, config,
      (SELECT count(*) FROM cti.raw_documents r WHERE r.source_id=s.id) AS documents,
      (SELECT count(*) FROM cti.collection_runs r WHERE r.source_id=s.id) AS runs
      FROM cti.data_sources s WHERE name IN (%s,%s) OR base_url=%s ORDER BY id''',
      (OLD_NAME,NEW_NAME,URL)).fetchall()
    need(len(sources)==1, 'Expected exactly one legacy MITRE source')
    s=sources[0]
    need(s['name']==OLD_NAME and s['source_type']=='taxii' and s['base_url']==URL
         and s['owner_organization_id'] is None and not s['enabled']
         and not s['redistribution_allowed'], 'Legacy source no longer in expected disabled unowned state')
    need(isinstance(s['config'],dict) and 'cti_management_scope' not in s['config'], 'Unexpected existing source configuration marker')
    return identity,counts,s


def main():
    print('CTI 30.3 | LOCAL PLATFORM OWNER REGISTRATION')
    print('No schema changes, new login, role assignment, import or publication.')
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    pwd=getpass.getpass('PostgreSQL sifresi: ')
    kwargs=dict(host='localhost',port=5432,dbname=DB,user=user,password=pwd,
                connect_timeout=10,row_factory=dict_row)
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        before=inspect(c)
    s=before[2]
    historical=bool(s['documents'] or s['runs'])
    print('OK: 51 tables / empty organizations, users, bindings, approvals')
    print('Legacy source ID:',s['id'],'documents:',s['documents'],'runs:',s['runs'])
    print('PLAN:', 'preserve legacy source, create separate disabled platform source' if historical
          else 'attach unused disabled legacy source to platform owner')
    name=input('Platform kurum adi [CTI Platformu]: ').strip() or 'CTI Platformu'
    need(1<=len(name)<=150 and all(ch.isprintable() for ch in name), 'Invalid organization name')
    print('Platform organization:',name)
    print('Source remains disabled; redistribution FALSE; no STIX access policy changed.')
    if input('Yerel kayit icin PLATFORM KUR yaz: ').strip() != 'PLATFORM KUR':
        print('IPTAL: no database writes'); return
    request=uuid.uuid4()
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE')
        c.execute("SET LOCAL lock_timeout='5s'")
        c.execute("SET LOCAL statement_timeout='30s'")
        c.execute('LOCK TABLE cti.organizations,cti.users,cti.v2_db_actor_bindings,cti.v2_common_intel_approvals,cti.data_sources,cti.collection_runs,cti.raw_documents IN SHARE ROW EXCLUSIVE MODE')
        need(inspect(c)==before,'Database state changed after preview; no write')
        org=c.execute('INSERT INTO cti.organizations(name,is_active) VALUES(%s,true) RETURNING id',(name,)).fetchone()['id']
        marker={'cti_management_scope':'platform_managed','license_review_status':'pending', 'terms_url':TERMS}
        if historical:
            source=c.execute('''INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,license_info,redistribution_allowed,config)
              VALUES(%s,%s,'taxii',%s,false,%s,false,%s) RETURNING id''',
              (org,NEW_NAME,URL,'MITRE ATT&CK terms review pending: '+TERMS,Jsonb(marker))).fetchone()['id']
        else:
            source=c.execute('''UPDATE cti.data_sources SET owner_organization_id=%s,config=config||%s
                WHERE id=%s AND owner_organization_id IS NULL AND enabled=false AND redistribution_allowed=false
                RETURNING id''',(org,Jsonb(marker),s['id'])).fetchone()['id']
        audit=c.execute('''INSERT INTO cti.audit_logs(organization_id,action,target_type,target_id,actor_kind,event_status,request_id,metadata)
          VALUES(%s,'platform.local_owner.register','organization',%s,'system','success',%s,%s) RETURNING id''',
          (org,str(org),request,Jsonb({'source_id':source,'legacy_source_preserved':historical,
            'db_session_role':user,'scope':'local_setup_only','publication_granted':False}))).fetchone()['id']
        row=c.execute('SELECT owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources WHERE id=%s',(source,)).fetchone()
        need(row=={'owner_organization_id':org,'enabled':False,'redistribution_allowed':False}, 'Source postcondition failed')
        need(c.execute('SELECT count(*) AS n FROM cti.v2_common_intel_approvals').fetchone()['n']==0,'Unexpected common approval')
    # Verify durable rows in a separate read-only transaction. Never automatically rerun on failure.
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION READ ONLY')
        row=c.execute('''SELECT o.id AS organization_id,o.name,s.id AS source_id,s.name AS source_name,s.enabled,s.redistribution_allowed
          FROM cti.organizations o JOIN cti.data_sources s ON s.owner_organization_id=o.id
          WHERE o.id=%s AND s.id=%s AND o.is_active''',(org,source)).fetchone()
        need(row is not None and not row['enabled'] and not row['redistribution_allowed'],'Post-commit verify failed; inspect before retry')
        need(c.execute('SELECT count(*) AS n FROM cti.audit_logs WHERE id=%s AND request_id=%s',(audit,request)).fetchone()['n']==1,'Audit verification failed; inspect before retry')
    print('PLATFORM OWNER REGISTERED:',dict(row))
    print('AUDIT ID:',audit)
    print('LEGACY SOURCE PRESERVED:',historical)
    print('DONE: committed and read-only verified. No import/publication or permission grants.')
    print('LIMIT: source marker is metadata, not enforced organization type; production onboarding not configured.')

if __name__=='__main__':
    try: main()
    except Exception as e:
        print('DURDU:',type(e).__name__,getattr(e,'sqlstate',None) or '')
        if isinstance(e,RuntimeError): print(str(e))
        print('Do not rerun blindly; if failure occurred after commit, registration may already exist.')
        raise SystemExit(1)
