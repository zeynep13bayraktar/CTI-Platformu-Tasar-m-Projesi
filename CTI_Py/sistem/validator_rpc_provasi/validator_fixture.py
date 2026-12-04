"""Fresh validation and restricted RPC tests, isolated schema only."""
import json, tempfile
from pathlib import Path
from importlib.metadata import version
from psycopg.types.json import Jsonb
from cti_31_2_prova import as_role, denied, need, S
ROLE='cti_stix_validator_service'
LIST='SELECT cti.v2_list_validation_queue(%s)'
SUB='SELECT cti.v2_submit_validation(%s,%s,%s,%s)'

def validate(obj):
    from stix2validator import validate_file, ValidationOptions
    with tempfile.TemporaryDirectory() as tmp:
        f=Path(tmp)/'object.json'
        f.write_text(json.dumps(obj,ensure_ascii=False),encoding='utf-8')
        result=validate_file(str(f),ValidationOptions(version='2.1'))
    errors=[str(x) for x in (getattr(result,'errors',None) or [])]
    warnings=[str(x) for x in (getattr(result,'warnings',None) or [])]
    ok=bool(result.is_valid)
    issues=[{'severity':'error','message':x} for x in errors]+[{'severity':'warning','message':x} for x in warnings]
    if not ok and not issues: issues=[{'severity':'error','message':'STIX validator rejected object'}]
    return ok,issues

def test_validator(c,env):
    need(version('stix2-validator')=='3.3.2','expected STIX validator 3.3.2')
    # Previous collector test ended with source disabled and 100 real queued items.
    need(as_role(c,ROLE,LIST,(100,))==[],'disabled source not visible to validator')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    # Add separate legacy and customer queued objects, outside collector scope.
    from hashlib import sha256
    for sid in (1,2):
        raw=json.dumps({'objects':[env['objects'][0]]})
        digest=sha256(raw.encode()).hexdigest()
        run=S(c,"INSERT INTO cti.collection_runs(source_id,status,fetched_count,processed_count) VALUES(%s,'pending',1,0) RETURNING id",(sid,))
        doc=S(c,"INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,raw_payload,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",(sid,run,'fixture.legacy.'+str(sid),'https://example.invalid/',Jsonb(json.loads(raw)),raw,digest))
        item=S(c,"INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status) VALUES(%s,0,%s,'queued') RETURNING id",(doc,Jsonb(env['objects'][0])))
        denied(c,ROLE,SUB,(item,Jsonb(env['objects'][0]),True,Jsonb([])),'out-of-scope queue write denied '+str(sid))
    first=as_role(c,ROLE,LIST,(100,))
    need(len(first)==100 and [q['payload'] for q in first]==env['objects'],'exact 100 real candidates, no legacy/customer items')
    need(as_role(c,ROLE,LIST,(1,))==first[:1],'bounded queue list')
    for limit in (0,101,None): denied(c,ROLE,LIST,(limit,),'bad list limit','22023')
    q=first[0]; args=(q['item_id'],Jsonb(q['payload']),True,Jsonb([]))
    denied(c,ROLE,'SELECT cti.submit_stix_validation(%s,%s,%s,%s)',args,'legacy direct validator function denied')
    for role in ('cti_ingest_service','cti_tenant_reader'):
        denied(c,role,LIST,(1,),role+' cannot list')
        denied(c,role,SUB,args,role+' cannot submit')
    for query in ('SELECT * FROM cti.stix_ingestion_items','SELECT * FROM cti.raw_documents','SELECT * FROM cti.stix_object_versions',"UPDATE cti.stix_ingestion_items SET status='validated' RETURNING id",'SELECT cti.import_validated_stix_item(1)'):
        denied(c,ROLE,query,(),'validator direct operation denied')
    denied(c,ROLE,SUB,(q['item_id'],Jsonb({}),True,Jsonb([])),'changed payload denied','P0001')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
    denied(c,ROLE,SUB,args,'disabled source submission denied')
    c.execute('UPDATE cti.data_sources SET enabled=true WHERE id=1')
    for i,q in enumerate(first,1):
        ok,issues=validate(q['payload'])
        need(ok and not issues,'fresh STIX check '+str(i))
        result=as_role(c,ROLE,SUB,(q['item_id'],Jsonb(q['payload']),ok,Jsonb(issues)))
        need(result=={'item_id':q['item_id'],'status':'validated'},'validated transition '+str(i))
    denied(c,ROLE,SUB,args,'repeated validation denied')
    need(as_role(c,ROLE,LIST,(100,))==[],'validated items no longer listed')
    bad=as_role(c,'cti_ingest_service','SELECT cti.v2_collect_taxii_page(%s)',(json.dumps({'objects':[{}],'more':False}),))
    need(bad['status']=='queued','synthetic invalid object queued')
    invalid=as_role(c,ROLE,LIST,(100,)); need(len(invalid)==1 and invalid[0]['payload']=={},'invalid item found')
    q=invalid[0]; ok,issues=validate(q['payload']); need(not ok and bool(issues),'fresh invalid STIX rejected by validator')
    result=as_role(c,ROLE,SUB,(q['item_id'],Jsonb(q['payload']),ok,Jsonb(issues)))
    need(result['status']=='rejected','invalid object stored as rejected')
    need(S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status='validated' AND validated_at IS NOT NULL AND attempts=1 AND imported_version_id IS NULL")==100,'100 validated only')
    need(S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status='rejected' AND processed_at IS NOT NULL AND imported_version_id IS NULL")==1,'one rejected only')
    need(S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status='queued'")==2,'legacy/customer untouched')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==0 and S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0,'no import/publication')
    need(S(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege('cti_stix_validator_service',p.oid,'EXECUTE')")==2,'validator exactly two CTI RPCs')
    need(S(c,"SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='cti' AND r.relkind IN ('r','v','p') AND (has_table_privilege('cti_stix_validator_service',r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('cti_stix_validator_service',r.oid,'SELECT,INSERT,UPDATE,REFERENCES'))")==0,'validator no direct table/column ACL')
    c.execute('UPDATE cti.data_sources SET enabled=false WHERE id=1')
