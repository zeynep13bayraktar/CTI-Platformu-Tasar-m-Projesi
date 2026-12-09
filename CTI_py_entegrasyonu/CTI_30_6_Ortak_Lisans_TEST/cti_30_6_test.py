"""Isolated regression candidate; no real identities, licenses or publication."""
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL
from tracked_fixture import assign
from final_rpc_ortak_istihbarat import run as legacy_run


def tests(connect,c,fx):
    with c.transaction():
        for name in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
        old_sql={f:h.scalar(c,'SELECT pg_get_functiondef(%s::regprocedure)',(f,)) for f in (
            'cti.stix_cross_org_marking_safe(bigint)',
            'cti.is_taxii_export_candidate(uuid,bigint,bigint)',
            'cti.v2_marking_allowed(bigint,bigint,bigint,boolean)',
            'cti.v2_grant_org_read(bigint,bigint,timestamptz,text,uuid)')}
        c.execute((h.BASE/'30_6_common_license_TEST.sql').read_text(encoding='utf-8'))
        for f,definition in old_sql.items():
            if h.scalar(c,'SELECT pg_get_functiondef(%s::regprocedure)',(f,))!=definition:
                raise AssertionError('Existing external/marking function modified: '+f)
    print('OK: isolated candidate / original external and marking functions unchanged',flush=True)
    findings=legacy_run(c)
    if findings: raise AssertionError('Legacy common regression returned findings')
    print('OK: previous common publication regression passed',flush=True)
    passes=0
    def scalar(q,args=()): return h.scalar(c,q,args)
    def check(label,actual,expected=True):
        nonlocal passes
        if actual!=expected: raise AssertionError(f'{label}: expected={expected!r} got={actual!r}')
        passes+=1; print('OK:',label,flush=True)
    def as_role(role):
        c.execute('RESET SESSION AUTHORIZATION')
        if role: c.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
    def denied(label,q,args=()):
        c.execute('SAVEPOINT negative')
        try:
            c.execute(q,args)
        except psycopg.Error as e:
            state=e.sqlstate
            c.execute('ROLLBACK TO SAVEPOINT negative'); c.execute('RELEASE SAVEPOINT negative')
            check(label,state,'42501')
        else:
            c.execute('ROLLBACK TO SAVEPOINT negative'); c.execute('RELEASE SAVEPOINT negative')
            raise AssertionError(label+' unexpectedly allowed')
    def reader(vid):
        return (scalar('SELECT cti.v2_can_read_version(%s)',(vid,)),
                scalar('SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(vid,)),
                scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(vid,)))
    allow=(True,True,True); deny=(False,False,False)
    def user(org,role):
        name='cti_306_'+uuid.uuid4().hex
        uid=scalar('INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,name+'@example.invalid','test:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(name)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(name)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(name,uid))
        if role: assign(c,uid,org,role)
        return uid,name
    def make_source(owner,name):
        return scalar('INSERT INTO cti.data_sources(name,source_type,base_url,owner_organization_id,redistribution_allowed,license_info,enabled,config) VALUES(%s,%s,%s,%s,false,%s,false,%s) RETURNING id',(name,'taxii','https://example.invalid/'+name,owner,'Synthetic license only',Jsonb({'license_review_status':'approved','cti_management_scope':'platform_managed'})))
    def import_object(src,marks,*,granular=False):
        obj={'type':'attack-pattern','id':'attack-pattern--'+str(uuid.uuid4()),'spec_version':'2.1','name':'Synthetic fixture','created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z','object_marking_refs':marks}
        if granular: obj['granular_markings']=[{'marking_ref':marks[0],'selectors':['name']}]
        envelope={'objects':[obj]}; raw=json.dumps(envelope,separators=(',',':'))
        doc=scalar('INSERT INTO cti.raw_documents(source_id,original_url,raw_payload,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s) RETURNING id',(src,'https://example.invalid/objects',Jsonb(envelope),raw,hashlib.sha256(raw.encode()).hexdigest()))
        item=scalar('INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status) VALUES(%s,0,%s,\'queued\') RETURNING id',(doc,Jsonb(obj)))
        # Synthetic validator result; no real license or source evidence.
        result=scalar('SELECT cti.submit_stix_validation(%s,%s,true,%s)',(item,Jsonb(obj),Jsonb([])))
        if result['status']!='validated': raise AssertionError('Fixture validation')
        result=scalar('SELECT cti.import_validated_stix_item(%s)',(item,))
        if result['status']!='imported': raise AssertionError('Fixture import')
        return result['version_id'],doc,obj
    def review(src,owner,uid,defs,expired=False):
        rid=uuid.uuid4(); license_text='Synthetic permission and notice; NOT an actual license.'
        now=datetime.now(timezone.utc)
        at=now-timedelta(hours=2) if expired else now-timedelta(seconds=2)
        until=now-timedelta(hours=1) if expired else now+timedelta(hours=1)
        c.execute('''INSERT INTO cti.v2_common_source_reviews(review_id,source_id,owner_id,source_name,source_type,source_url,license_label,license_url,license_text,license_sha256,reviewed_markings,reviewed_by,reviewed_at,valid_until)
          SELECT %s,id,%s,name,source_type,base_url,license_info,%s,%s,%s,%s,%s,%s,%s FROM cti.data_sources WHERE id=%s''',(rid,owner,'https://example.invalid/license',license_text,hashlib.sha256(license_text.encode()).hexdigest(),Jsonb(defs),uid,at,until,src))
        return rid
    pub='SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)'
    def args(v): return (v,'Synthetic source','Synthetic license','Synthetic marking',uuid.uuid4())
    def revoke(r): c.execute('UPDATE cti.v2_common_source_reviews SET revoked_at=clock_timestamp(),revoke_reason=%s WHERE review_id=%s',('Synthetic revocation',r))
    with c.transaction(force_rollback=True):
        check('52 isolated tables; live schema untouched',scalar("SELECT count(*) FROM pg_tables WHERE schemaname='cti'"),52)
        platform=scalar("INSERT INTO cti.organizations(name,v2_platform_owner) VALUES('Synthetic platform',true) RETURNING id")
        customer=scalar("INSERT INTO cti.organizations(name) VALUES('Synthetic customer') RETURNING id")
        pu,pr=user(platform,'CTI v2 Org Administrator'); _,vr=user(customer,'CTI v2 Viewer'); _,nr=user(customer,None); _,cr=user(customer,'CTI v2 Org Administrator')
        src=make_source(platform,'reviewed-source'); other=make_source(customer,'other-source'); exp=make_source(platform,'expired-source')
        mark='marking-definition--'+str(uuid.uuid4()); unknown='marking-definition--'+str(uuid.uuid4())
        defs={mark:{'id':mark,'type':'marking-definition','spec_version':'2.1','definition_type':'statement','definition':{'statement':'Synthetic copyright notice'}}}
        v,doc,obj=import_object(src,[mark]); bad,_,_=import_object(src,[mark,unknown]); gran,_,_=import_object(src,[mark],granular=True); foreign,_,_=import_object(other,[mark]); expired_v,_,_=import_object(exp,[mark]); tampered,tamper_doc,_=import_object(src,[mark])
        c.execute('UPDATE cti.raw_documents SET raw_text=%s WHERE id=%s',('tampered',tamper_doc))
        as_role(pr); denied('metadata alone cannot authorize common publication',pub,args(v)); as_role(vr); check('private object hidden',reader(v),deny)
        as_role(None); rid=review(src,platform,pu,defs); review(exp,platform,pu,defs,expired=True)
        check('ordinary cross-org marking still denies statement',scalar('SELECT cti.stix_cross_org_marking_safe(%s)',(v,)),False)
        as_role(vr); denied('reader cannot execute review helper','SELECT cti.v2_platform_common_review(%s)',(v,)); denied('reader cannot read internal review registry','SELECT count(*) FROM cti.v2_common_source_reviews'); denied('viewer cannot publish',pub,args(v)); check('source approval alone does not publish object',reader(v),deny)
        as_role(pr); denied('unknown extra marking',pub,args(bad)); denied('granular marking',pub,args(gran)); denied('expired source review',pub,args(expired_v)); denied('modified raw provenance',pub,args(tampered)); denied('foreign object publisher',pub,args(foreign))
        as_role(cr); denied('customer cannot reuse statement exception',pub,args(foreign))
        as_role(pr); c.execute(pub,args(v)); as_role(None)
        check('publication bound to immutable review',scalar('SELECT source_review_id FROM cti.v2_common_intel_approvals WHERE version_id=%s',(v,)),rid)
        check('no external redistribution flag',scalar('SELECT redistribution_allowed FROM cti.object_access_policies WHERE version_id=%s',(v,)),False)
        as_role(vr); check('authorized customer reads common object',reader(v),allow); check('raw source document remains private',scalar('SELECT count(*) FROM cti.raw_documents WHERE id=%s',(doc,)),0)
        as_role(nr); check('no RBAC means no read',reader(v),deny)
        as_role(None); revoke(rid)
        as_role(vr); check('review revocation blocks common read',reader(v),deny)
        as_role(None); denied('review cannot be unrevoked','UPDATE cti.v2_common_source_reviews SET revoked_at=NULL,revoke_reason=NULL WHERE review_id=%s',(rid,)); denied('review history cannot be deleted','DELETE FROM cti.v2_common_source_reviews WHERE review_id=%s',(rid,))
        rid2=review(src,platform,pu,defs); as_role(vr); check('new source review does not revive old publication',reader(v),deny)
        as_role(pr); c.execute('SELECT cti.v2_revoke_common(%s,%s,%s)',(v,'Review revision changed',uuid.uuid4())); c.execute(pub,args(v))
        as_role(vr); check('explicit republish under new review',reader(v),allow)
        as_role(None); c.execute('UPDATE cti.data_sources SET license_info=%s WHERE id=%s',('Changed',src)); check('source metadata change retires review',scalar('SELECT revoked_at IS NOT NULL FROM cti.v2_common_source_reviews WHERE review_id=%s',(rid2,)))
        c.execute('UPDATE cti.data_sources SET license_info=%s WHERE id=%s',('Synthetic license only',src)); as_role(vr); check('restored old metadata cannot revive review',reader(v),deny)
        as_role(None); print('30.6 NEW CHECKS PASSED:',passes,flush=True)
    print('30.6 TEST ONLY: no production license approval, identity, publication, API delivery or live migration.',flush=True)
    return []

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),str(exc) if isinstance(exc,(RuntimeError,AssertionError)) else 'Details suppressed; inspect last test label.',flush=True)
        raise SystemExit(1)
