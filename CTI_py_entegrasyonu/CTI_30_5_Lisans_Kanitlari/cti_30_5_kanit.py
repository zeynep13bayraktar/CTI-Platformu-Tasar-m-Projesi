"""CTI 30.5 - evidence capture only; no database writes or license approval."""
import getpass
import re
import unicodedata
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
import psycopg
from stix2validator import ValidationOptions, validate_file

ROOT = Path(__file__).resolve().parent
REF = "marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"
BASE = "https://attack-taxii.mitre.org/api/v21/"
URL = BASE + "collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/" + REF + "/"
TERMS = "https://attack.mitre.org/resources/terms-of-use/"
LICENSE_RAW = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
STATEMENT = "Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."

def need(condition, message):
    if not condition:
        raise RuntimeError(message)

def fetch(url, accept):
    req = Request(url, headers={"Accept": accept, "User-Agent": "els-cti-evidence/1.0"})
    with urlopen(req, timeout=30) as response:
        need(response.geturl() == url, "Unexpected redirect; review source")
        data = response.read(2_000_001)
        need(0 < len(data) <= 2_000_000, "Unexpected response size")
        return data


def match_license(visible):
    normalized = unicodedata.normalize("NFKC", visible).casefold()
    normalized = re.sub(r"[®™]", "", normalized)
    normalized = re.sub(r"[‐‑–—]", "-", normalized)
    normalized = " ".join(normalized.split())
    clauses = (
        "the mitre corporation (mitre) hereby grants you a non-exclusive, royalty-free license to use att&ck for research, development, and commercial purposes",
        "any copy you make for such purposes is authorized provided that you reproduce mitre's copyright designation and this license in any such copy",
    )
    normalized = normalized.replace("’", "'")
    return (all(clause in normalized for clause in clauses)
            and re.search(r"©\s*20\d{2}\s+the mitre corporation", normalized) is not None
            and "this work is reproduced and distributed with the permission of the mitre corporation" in normalized)


def capture_raw_license(folder):
    req = Request(LICENSE_RAW, headers={"Accept":"text/plain", "Accept-Encoding":"identity",
                                       "User-Agent":"els-cti-evidence/1.2"})
    with urlopen(req, timeout=30) as response:
        data = response.read(2_000_001)
        need(0 < len(data) <= 2_000_000, "Unexpected license response size")
        meta = {"status":response.status, "url":response.geturl(),
                "content_type":response.headers.get("Content-Type", ""),
                "content_encoding":response.headers.get("Content-Encoding", "identity"),
                "bytes":len(data), "sha256":hashlib.sha256(data).hexdigest(),
                "retrieved_at":datetime.now(timezone.utc).isoformat()}
    (folder/"LICENSE.txt").write_bytes(data)
    (folder/"license_response_metadata.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    print("LICENSE HTTP:", meta["status"], meta["content_type"], meta["bytes"], "bytes")
    print("LICENSE URL:", meta["url"])
    need(meta["url"] == LICENSE_RAW and meta["status"] == 200, "Unexpected license URL or status")
    need(meta["content_type"].split(";")[0].strip().lower() == "text/plain", "Expected plain text license")
    need(meta["content_encoding"].lower() in ("", "identity"), "Unexpected license encoding")
    visible = data.decode("utf-8-sig", errors="strict")
    need(not visible.lstrip().startswith("<"), "Unexpected HTML content")
    need(match_license(visible), "Expected license clauses or attribution absent; manual review required")
    return data, meta


def main():
    print("CTI 30.5 | READ ONLY PROVENANCE + LICENSE EVIDENCE")
    username = input("PostgreSQL kullanicisi [postgres]: ").strip() or "postgres"
    password = getpass.getpass("PostgreSQL sifresi: ")
    with psycopg.connect(host="localhost", port=5432, dbname="cti_platformu_vt",
                         user=username, password=password, connect_timeout=5) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        need(c.execute("SELECT current_database(), current_setting('transaction_read_only')").fetchone()
             == ("cti_platformu_vt", "on"), "Wrong database or mode")
        source = c.execute("""SELECT ds.id,o.name,ds.enabled,ds.redistribution_allowed,
             ds.config->>'cti_management_scope',ds.config->>'license_review_status',
             ds.config->>'terms_url' FROM cti.data_sources ds
             JOIN cti.organizations o ON o.id=ds.owner_organization_id AND o.is_active
             WHERE ds.name=%s AND ds.base_url=%s AND ds.source_type='taxii'""",
             ("MITRE ATT&CK TAXII",BASE)).fetchall()
        need(source == [(1,"els",False,False,"platform_managed","pending",TERMS)], "Source state changed")
        print("OK: els / disabled source / license pending / external distribution denied")
        rows = c.execute("""SELECT v.version_id,
            p.visibility='private' AND NOT p.redistribution_allowed AS private_ok,
            v.payload->'object_marking_refs' = jsonb_build_array(%s::text)
              AND NOT (v.payload ? 'granular_markings') AS marking_ok,
            (SELECT count(*) FROM cti.object_sources os WHERE os.version_id=v.version_id)=1
              AS one_provenance,
            EXISTS(SELECT 1 FROM cti.object_sources os
              JOIN cti.raw_documents rd ON rd.id=os.document_id
              JOIN cti.stix_ingestion_items i ON i.document_id=rd.id
              WHERE os.version_id=v.version_id AND rd.source_id=1
              AND os.extraction_method='validated_stix_import'
              AND i.imported_version_id=v.version_id AND i.status='imported'
              AND i.validated_at IS NOT NULL AND i.candidate_payload=v.payload
              AND rd.raw_payload->'objects'->i.item_index=v.payload) AS provenance_ok,
            NOT EXISTS(SELECT 1 FROM cti.stix_version_conflicts cf
               WHERE cf.existing_version_id=v.version_id AND cf.status IN ('open','reviewing')) AS conflict_ok
            FROM cti.stix_object_versions v JOIN cti.object_access_policies p USING(version_id)
            JOIN cti.organizations o ON o.id=p.owner_organization_id
            WHERE o.name='els' ORDER BY v.version_id""",(REF,)).fetchall()
        need(len(rows)==25 and all(all(x is True for x in row[1:]) for row in rows),
             "Expected 25 private objects with matching provenance and no open conflict")
        need(c.execute("SELECT count(*) FROM cti.v2_common_intel_approvals WHERE status='approved'").fetchone()[0]==0,
             "Unexpected active common approvals")
        doc = c.execute("""SELECT raw_text,content_hash FROM cti.raw_documents
                           WHERE source_id=1""").fetchall()
        need(len(doc)==1 and isinstance(doc[0][0],str) and
             hashlib.sha256(doc[0][0].encode("utf-8")).hexdigest()==doc[0][1], "Raw document hash mismatch")
        print("OK: 25 private objects / original source and validated queue / no extra provenance / no open conflicts")
        print("OK: original raw document hash / no common approvals")
    raw = fetch(URL,"application/taxii+json;version=2.1")
    envelope=json.loads(raw)
    objects=envelope.get("objects")
    need(isinstance(objects,list) and len(objects)==1 and envelope.get("more",False) is False,
         "Unexpected marking response")
    obj=objects[0]
    need(obj.get("id")==REF and obj.get("type")=="marking-definition"
         and obj.get("spec_version")=="2.1" and obj.get("definition_type")=="statement"
         and obj.get("definition")=={"statement":STATEMENT}, "Marking content changed; manual review required")
    with tempfile.TemporaryDirectory() as temp:
        f=Path(temp)/"marking.json"
        f.write_text(json.dumps(obj,ensure_ascii=False),encoding="utf-8")
        result=validate_file(str(f),ValidationOptions(version="2.1"))
        need(result.is_valid,"Marking STIX validation failed")
    folder=ROOT/"evidence"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    folder.mkdir(parents=True,exist_ok=False)
    print("EVIDENCE:", folder)
    files={"marking_taxii.json":raw,
           "marking.json":json.dumps(obj,ensure_ascii=False,indent=2).encode("utf-8")}
    for name,data in files.items():
        (folder/name).write_bytes(data)
    print("OK: official marking fetched and STIX validated / saved")
    # The official website may return an empty/challenge page even with HTTP 200.
    # Use the official STIX 2.1 repository's actual license file, not an HTML scrape.
    try:
        terms, license_meta = capture_raw_license(folder)
    except Exception:
        (folder/"status.txt").write_text("INCOMPLETE - manual review required; no publication or license approval.\n", encoding="utf-8")
        print("INCOMPLETE EVIDENCE:", folder)
        raise
    files.update({name:(folder/name).read_bytes() for name in (
        "LICENSE.txt", "license_response_metadata.json")})
    manifest={"retrieved_at":datetime.now(timezone.utc).isoformat(),
              "source_id":1,"owner":"els","marking_url":URL,"terms_url":TERMS,
              "license_evidence_url":LICENSE_RAW,"license_evidence_file":"LICENSE.txt",
              "license_evidence_media_type":license_meta["content_type"],
              "version_ids":[row[0] for row in rows],
              "original_document_sha256":doc[0][1],
              "sha256":{n:hashlib.sha256(v).hexdigest() for n,v in files.items()},
              "review_status":"pending","publication_allowed":False,"external_distribution_allowed":False}
    (folder/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    print("OK: official LICENSE.txt saved / SHA256 recorded (not legal approval)")
    print("EVIDENCE:",folder)
    print("DONE: no database modifications; publication remains blocked.")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        print("STOP:",type(e).__name__,str(e))
        raise SystemExit(1)
