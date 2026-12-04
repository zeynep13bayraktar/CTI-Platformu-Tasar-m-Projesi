"""CTI 30.2: local read-only database inspection and bounded MITRE TAXII sample."""
import argparse
import getpass
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen, HTTPRedirectHandler, build_opener

ROOT=Path(__file__).resolve().parent
DB="cti_platformu_vt"
SOURCE="MITRE ATT&CK TAXII"
API="https://attack-taxii.mitre.org/api/v21/"
COLLECTION="x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019"
LIMIT=25
MAX_BYTES=10*1024*1024

def digest(data):
    return hashlib.sha256(data).hexdigest()

def preflight():
    import psycopg
    from psycopg.rows import dict_row
    user=input("PostgreSQL kullanicisi [postgres]: ").strip() or "postgres"
    password=getpass.getpass("PostgreSQL sifresi: ")
    expected=json.loads((ROOT/"expected_functions.json").read_text(encoding="utf-8"))
    with psycopg.connect(host="localhost",port=5432,dbname=DB,user=user,password=password,
                         connect_timeout=10,row_factory=dict_row) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        def one(q,params=None):
            return conn.execute(q,params).fetchone()
        def allrows(q,params=None):
            return conn.execute(q,params).fetchall()
        identity=one("SELECT current_database() AS db, current_setting('transaction_read_only') AS readonly, current_setting('server_version_num')::int AS version")
        if identity["db"]!=DB or identity["readonly"]!="on" or identity["version"]//10000!=18:
            raise RuntimeError("Unexpected target or transaction mode")
        tables=one("SELECT count(*) AS n FROM pg_tables WHERE schemaname='cti'")["n"]
        if tables!=51: raise RuntimeError("Expected 51 tables")
        print("OK: cti_platformu_vt | 51 tables | READ ONLY")
        funcs={}
        for sig,e in expected.items():
            row=one("""SELECT pg_get_functiondef(p.oid) AS definition,
                        pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS definer,
                        has_function_privilege('cti_ingest_service',p.oid,'EXECUTE') AS ingest_execute,
                        has_function_privilege('cti_stix_validator_service',p.oid,'EXECUTE') AS validator_execute,
                        has_function_privilege('cti_tenant_reader',p.oid,'EXECUTE') AS reader_execute,
                        EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                               WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute
                        FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",("cti."+sig,))
            if row is None: raise RuntimeError("Missing function: "+sig)
            definition=row.pop("definition")
            row["definition_matches_old"]=digest(definition.replace("\r\n","\n").strip().encode())==e["sha256"]
            row["owner_matches_old"]=row["owner"]==e["owner"]
            row["mode_matches_old"]=row["definer"]==e["definer"]
            funcs[sig]=row
            print(sig,json.dumps(row))
        sources=allrows("""SELECT id,name,source_type,owner_organization_id,enabled,redistribution_allowed
                           FROM cti.data_sources WHERE name=%s AND base_url=%s ORDER BY id""",(SOURCE,API))
        counts=one("""SELECT (SELECT count(*) FROM cti.organizations) AS organizations,
                      (SELECT count(*) FROM cti.organizations WHERE is_active) AS active_organizations,
                      (SELECT count(*) FROM cti.stix_object_versions) AS versions,
                      (SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS
                       (SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)) AS orphan_versions""")
        report={"identity":identity,"tables":tables,"functions":funcs,"sources":sources,"counts":counts}
        print("SOURCE:",json.dumps(sources,ensure_ascii=False))
        print("COUNTS:",json.dumps(counts))
        if len(sources)!=1 or not sources[0]["enabled"] or sources[0]["owner_organization_id"] is None:
            print("IMPORT BLOCKED: unique active owned source required.")
        if any(not r["definition_matches_old"] or not r["owner_matches_old"] or not r["mode_matches_old"]
               or r["reader_execute"] or r["public_execute"] for r in funcs.values()):
            print("IMPORT BLOCKED: function definition/ACL review required.")
        return report

def parse_page(raw):
    envelope=json.loads(raw.decode("utf-8-sig"))
    if not isinstance(envelope,dict): raise ValueError("Expected TAXII envelope")
    objs=envelope.get("objects")
    if not isinstance(objs,list) or not 1<=len(objs)<=LIMIT: raise ValueError("Missing/empty/oversized page")
    if any(not isinstance(o,dict) for o in objs): raise ValueError("Non-object entry")
    if "more" in envelope and type(envelope["more"]) is not bool: raise ValueError("Invalid more flag")
    return envelope

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def fetch():
    url=API+"collections/"+COLLECTION+"/objects/?"+urlencode({"limit":LIMIT})
    req=Request(url,headers={"Accept":"application/taxii+json;version=2.1","User-Agent":"CTI-academic-local/0.2"})
    with build_opener(NoRedirect()).open(req,timeout=45) as response:
        if response.geturl()!=url or urlsplit(response.geturl()).hostname!="attack-taxii.mitre.org":
            raise RuntimeError("Unexpected endpoint")
        raw=response.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES: raise ValueError("Response too large")
        content_type=response.headers.get("Content-Type","")
        if "application/taxii+json" not in content_type.lower(): raise ValueError("Unexpected response content type")
    return raw,parse_page(raw),url

def save_sample(raw,envelope,url,preflight_report):
    from stix2validator import validate_file, ValidationOptions
    snapshots=ROOT/"snapshots"
    snapshots.mkdir(exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("mitre_%Y%m%dT%H%M%SZ_"),dir=snapshots))
    (folder/"raw_taxii.json").write_bytes(raw)
    (folder/"preflight.json").write_text(json.dumps(preflight_report,indent=2,ensure_ascii=False),encoding="utf-8")
    results=[]
    for idx,obj in enumerate(envelope["objects"]):
        data=json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
        f=folder/f"object_{idx:03d}.json"
        f.write_bytes(data)
        result=validate_file(str(f),ValidationOptions(version="2.1"))
        valid=bool(result.is_valid)
        errors=[str(x) for x in (getattr(result,"errors",None) or [])]
        warnings=[str(x) for x in (getattr(result,"warnings",None) or [])]
        results.append({"file":f.name,"id":obj.get("id"),"type":obj.get("type"),"valid":valid,
                        "sha256":digest(data),"errors":errors,"warnings":warnings})
        print(f"STIX {idx+1}/{len(envelope['objects'])}: {obj.get('type')} | {'VALID' if valid else 'INVALID'}")
    meta={"source":SOURCE,"url":url,"retrieved_at":datetime.now(timezone.utc).isoformat(),
          "raw_sha256":digest(raw),"count":len(results),"valid":sum(x["valid"] for x in results),
          "more":envelope.get("more",False),"scope":"one bounded page only",
          "redistribution_allowed":False,"results":results}
    (folder/"manifest.json").write_text(json.dumps(meta,indent=2,ensure_ascii=False),encoding="utf-8")
    (folder/"COMPLETE").write_text(meta["raw_sha256"]+"\n",encoding="ascii")
    print("FETCHED:",meta["count"],"VALID:",meta["valid"],"INVALID:",meta["count"]-meta["valid"],"MORE:",meta["more"])
    print("SNAPSHOT:",folder)
    print("NO DB WRITES. No publication permission granted.")

def self_test():
    raw=b'{"objects":[{"type":"identity"}],"more":true}'
    assert parse_page(raw)["more"] is True
    for bad in (b'{}',b'{"objects":[]}',b'{"objects":[0]}',b'{"objects":[{}],"more":"true"}',
                json.dumps({"objects":[{}]*26}).encode()):
        try: parse_page(bad)
        except ValueError: pass
        else: raise AssertionError("Invalid page accepted")
    print("SELF TEST: envelope shape, size, flag, raw hash OK",digest(raw)[:12])

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    if args.self_test: self_test(); return
    report=preflight()
    if not args.check_only:
        raw,envelope,url=fetch()
        save_sample(raw,envelope,url,report)
    print("DONE: read-only inspection; no database modifications.")

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("DURDU:",type(exc).__name__,getattr(exc,"sqlstate",None) or "")
        if isinstance(exc,(ValueError,RuntimeError,ImportError)): print(str(exc))
        raise SystemExit(1)
