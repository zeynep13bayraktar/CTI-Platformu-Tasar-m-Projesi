"""Schema-only test fixtures, not production identities or authorizations."""
import copy, json, uuid
from datetime import datetime, timedelta
from hashlib import sha256
from psycopg.types.json import Jsonb
from cti_31_2_prova import as_role, denied, need, S
from validator_fixture import validate, ROLE as VALIDATOR, LIST as VLIST, SUB
ROLE='cti_v2_import_service'
LIST='SELECT cti.v2_list_import_queue(%s)'
CALL='SELECT cti.v2_import_item(%s)'
COLLECT='SELECT cti.v2_collect_taxii_page(%s)'

def enqueue(c,payload):
    q=as_role(c,'cti_ingest_service',COLLECT,(json.dumps({'objects':[payload],'more':False}),))
    need(q['status']=='queued','fixture queued by collector')
    item=S(c,'SELECT id FROM cti.stix_ingestion_items WHERE document_id=%s',(q['document_id'],))
    ok,issues=validate(payload)
    need(ok and not issues,'fresh fixture validation')
    need(as_role(c,VALIDATOR,SUB,(item,Jsonb(payload),ok,Jsonb(issues)))['status']=='validated','fixture validated by validator')
    return item,q['document_id']

def admin_fixture(c,payload,sid):
    raw=json.dumps({'objects':[payload],'more':False}); digest=sha256(raw.encode()).hexdigest()
    run=S(c,"INSERT INTO cti.collection_runs(source_id,status,fetched_count,processed_count) VALUES(%s,'pending',1,0) RETURNING id",(sid,))
    doc=S(c,"INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,raw_payload,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",(sid,run,'fixture.admin.'+str(uuid.uuid4()),'https://example.invalid/',Jsonb(json.loads(raw)),raw,digest))
    item=S(c,"INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status) VALUES(%s,0,%s,'queued') RETURNING id",(doc,Jsonb(payload)))
    ok,issues=validate(payload); need(ok and not issues,'admin fixture fresh STIX validation')
    need(S(c,'SELECT cti.submit_stix_validation(%s,%s,%s,%s)',(item,Jsonb(payload),ok,Jsonb(issues)))['status']=='validated','admin fixture validated')
    return item,doc

def test_importer(c,env):
    # 31.3 regression leaves source disabled, 100 validated real objects and rejected fixture.
    need(as_role(c,ROLE,LIST,(100,))==[],'disabled source hidden from importer')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    ids=as_role(c,ROLE,LIST,(100,)); need(len(ids)==100,'100 validated candidates')
    need(as_role(c,ROLE,LIST,(1,))==ids[:1],'bounded import list')
    for lim in (0,101,None): denied(c,ROLE,LIST,(lim,),'invalid list limit','22023')
    for role in ('cti_ingest_service',VALIDATOR,'cti_tenant_reader'):
        denied(c,role,LIST,(1,),role+' cannot list import queue')
        denied(c,role,CALL,(ids[0],),role+' cannot import')
    for q,args in [('SELECT * FROM cti.stix_ingestion_items',()),('SELECT * FROM cti.stix_object_versions',()),('SELECT * FROM cti.raw_documents',()),('SELECT cti.import_validated_stix_item(%s)',(ids[0],)),('SELECT cti.v2_import_candidates(NULL,1)',()),("UPDATE cti.data_sources SET enabled=false RETURNING id",()),('SELECT cti.v2_collect_taxii_page(%s)',('{}',)),('SELECT cti.v2_list_validation_queue(1)',()),("UPDATE cti.object_access_policies SET visibility='public' RETURNING version_id",())]:
        denied(c,ROLE,q,args,'direct operation denied: '+q.split('(')[0])
    for item, in c.execute("SELECT id FROM cti.stix_ingestion_items WHERE status IN ('queued','rejected')").fetchall():
        denied(c,ROLE,CALL,(item,),'queued/rejected denied')
    # Validated admin/legacy rows do not become eligible for service ingestion.
    old,doc=admin_fixture(c,env['objects'][0],1)
    denied(c,ROLE,CALL,(old,),'validated legacy row denied')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    denied(c,ROLE,CALL,(ids[0],),'disabled source import denied')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0,'no premature import')
    for n,item in enumerate(ids,1):
        need(as_role(c,ROLE,CALL,(item,))=={'status':'imported'},'new real item '+str(n))
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==100,'100 actual new versions')
    need(S(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=1 AND visibility='private' AND NOT redistribution_allowed")==100,'100 private platform policies')
    need(S(c,"SELECT count(*) FROM cti.object_sources WHERE extraction_method='validated_stix_import'")==100,'100 source links')
    need(c.execute('SELECT v.payload FROM cti.stix_ingestion_items i JOIN cti.stix_object_versions v ON v.version_id=i.imported_version_id WHERE i.id=ANY(%s) ORDER BY i.id',(ids,)).fetchall()==[(o,) for o in env['objects']],'exact 100 original payloads')
    denied(c,ROLE,CALL,(ids[0],),'already processed item not eligible')
    need(as_role(c,ROLE,LIST,(100,))==[],'processed items leave queue')
    # Same content in distinct collector page: provenance only.
    base=next(o for o in env['objects'] if 'name' in o and 'modified' in o)
    item,doc=enqueue(c,base)
    need(as_role(c,ROLE,CALL,(item,))=={'status':'duplicate'},'duplicate through importer')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==100,'duplicate did not create version')
    need(S(c,'SELECT count(*) FROM cti.object_sources WHERE document_id=%s',(doc,))==1,'duplicate provenance preserved')
    changed=copy.deepcopy(base); changed['name']+=' (isolated conflict fixture)'
    item,doc=enqueue(c,changed)
    need(as_role(c,ROLE,CALL,(item,))=={'status':'conflict'},'same version changed content quarantined')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==100,'conflict did not overwrite version')
    need(S(c,"SELECT count(*) FROM cti.stix_version_conflicts WHERE document_id=%s AND incoming_payload=%s AND status='open'",(doc,Jsonb(changed)))==1,'conflict original incoming content preserved')
    # Later version, same ID, allowed only for private platform-owned history.
    newer=copy.deepcopy(base); newer['modified']=(datetime.fromisoformat(base['modified'].replace('Z','+00:00'))+timedelta(seconds=1)).isoformat(timespec='milliseconds').replace('+00:00','Z'); newer['name']+=' (isolated version fixture)'
    item,doc=enqueue(c,newer)
    need(as_role(c,ROLE,CALL,(item,))=={'status':'imported'},'new version imported')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions WHERE stix_id=%s',(base['id'],))==2,'old and new version coexist')
    # Relationship fixture: references existing imported STIX objects, not an attack action.
    a,b=[o for o in env['objects'] if 'modified' in o][:2]
    rel={'type':'relationship','spec_version':'2.1','id':'relationship--'+str(uuid.uuid4()),'created':'2024-01-01T00:00:00.000Z','modified':'2024-01-01T00:00:00.000Z','relationship_type':'related-to','source_ref':a['id'],'target_ref':b['id']}
    item,doc=enqueue(c,rel)
    need(as_role(c,ROLE,CALL,(item,))=={'status':'imported'},'relationship imported')
    need(c.execute('SELECT r.relationship_type,r.source_ref,r.target_ref FROM cti.relationship_index r JOIN cti.stix_object_versions v USING(version_id) WHERE v.stix_id=%s',(rel['id'],)).fetchone()==('related-to',a['id'],b['id']),'exact relationship index')
    # A foreign-owned collision is denied without granting or linking foreign content.
    foreign=copy.deepcopy(base); foreign['id']=foreign['type']+'--'+str(uuid.uuid4())
    fitem,fdoc=admin_fixture(c,foreign,2)
    denied(c,ROLE,CALL,(fitem,),'validated customer row denied')
    result=S(c,'SELECT cti.import_validated_stix_item(%s)',(fitem,)); need(result['status']=='imported','foreign owner fixture created by admin')
    item,doc=enqueue(c,foreign)
    denied(c,ROLE,CALL,(item,),'foreign owned ID denied')
    need(S(c,'SELECT count(*) FROM cti.object_sources WHERE document_id=%s',(doc,))==0,'no foreign provenance link')
    need(S(c,"SELECT count(*) FROM cti.object_access_policies WHERE owner_organization_id=2 AND visibility='private'")==1,'foreign policy unchanged')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==103,'100 actual + 1 version + 1 relation + 1 customer fixture')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0 and S(c,'SELECT count(*) FROM cti.organization_object_grants')==0 and S(c,'SELECT count(*) FROM cti.taxii_release_decisions')==0,'no publication/grants/export')
    need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege('cti_v2_import_service',p.oid,'EXECUTE')")==2,'importer exactly two CTI RPCs')
    need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege('cti_v2_import_service',r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('cti_v2_import_service',r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))")==0,'importer no direct table/column ACL')
    need(S(c,"SELECT count(*) FROM pg_roles WHERE rolname IN ('cti_v2_import_service','cti_v2_importer_rpc_owner') AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls")==2,'importer roles NOLOGIN and non-elevated')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    need(as_role(c,ROLE,LIST,(100,))==[],'disabled final source hidden')
