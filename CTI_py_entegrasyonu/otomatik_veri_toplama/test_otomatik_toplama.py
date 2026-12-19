"""Otomatik veri toplama modulu icin birim, STIX 2.1, surumleme, atomik lease, export ve sozlesme testleri."""
import io
import xml.etree.ElementTree as ET
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError

from .adapters import MitreTaxiiAdapter, PagePayload, RawFetchEvidence
from .config import SOURCES, SOURCES_BY_CODE, resolve_source
from .http_client import HostRateGate, HttpFetchError, RateLimitStop, SafeHttpClient
from .monitor import build_pipeline_summary, build_source_metadata, format_status_table
from .normalizer import (
    StableUuidV4Registry,
    build_pipeline_pages,
    normalize_cisa_kev_json,
    normalize_feodo_csv,
    normalize_mitre_taxii,
    normalize_sans_rss,
)
from .pipeline import LocalStagingPipeline, PostgresRpcBridge, validate_stix_payload
from .scheduler import compute_exit_code, is_source_due, parse_args, run_cycle

SAMPLE_FEODO_CSV = b"""# Feodo Tracker IP Blocklist
first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2026-12-10 08:15:00,198.51.100.10,443,online,2026-12-15,QakBot
2026-12-10 09:00:00,198.51.100.10,8443,online,2026-12-16,Emotet
,203.0.113.25,8080,offline,,Pikabot
2026-12-11 09:00:00,bozuk-ip,80,online,2026-12-16,Invalid
"""

SAMPLE_SANS_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>SANS Internet Storm Center</title>
  <item>
    <title>Active Exploitation of CVE-2026-12345 in Edge Appliances</title>
    <link>https://isc.sans.edu/diary/31000</link>
    <guid>https://isc.sans.edu/diary/31000</guid>
    <pubDate>Tue, 15 Dec 2026 12:00:00 +0000</pubDate>
    <description>&lt;p&gt;Observed scanning targeting CVE-2026-12345 on perimeter gateways.&lt;/p&gt;</description>
  </item>
  <item>
    <title>Undated Threat Note</title>
    <link>https://isc.sans.edu/diary/31001</link>
    <guid>https://isc.sans.edu/diary/31001</guid>
    <description>Advisory without publication date.</description>
  </item>
</channel></rss>
"""

SAMPLE_CISA_KEV = json.dumps(
    {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-12345",
                "vendorProject": "ExampleVendor",
                "product": "EdgeGateway",
                "vulnerabilityName": "ExampleVendor EdgeGateway Command Injection",
                "dateAdded": "2026-12-12",
                "shortDescription": "ExampleVendor EdgeGateway contains a command injection vulnerability.",
                "requiredAction": "Apply mitigations per vendor instructions.",
            },
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "NoDateVendor",
                "product": "Router",
                "vulnerabilityName": "NoDateVendor Router Overflow",
                "dateAdded": "",
                "shortDescription": "Missing dateAdded sample.",
                "requiredAction": "Update firmware.",
            },
        ],
    }
).encode("utf-8")

SAMPLE_MITRE_TAXII = json.dumps(
    {
        "more": False,
        "objects": [
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": "attack-pattern--01a5a209-b94c-450b-b7f9-946497d91055",
                "created": "2020-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z",
                "name": "Windows Management Instrumentation",
                "description": "Adversaries may abuse WMI to execute malicious commands.",
            }
        ],
    }
).encode("utf-8")


class _FakeResp:
    def __init__(self, body: bytes, status: int = 200, url: str = "https://example.test/data", ctype: str = "application/json"):
        self._buf = io.BytesIO(body)
        self.status = status
        self._url = url
        self.headers = {"Content-Type": ctype}

    def geturl(self):
        return self._url

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class OtomatikVeriToplamaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.db_path = self.tmp_path / "state.sqlite3"
        self.rate_path = self.tmp_path / "rate.sqlite3"
        self.registry = StableUuidV4Registry(self.db_path)
        self.pipeline = LocalStagingPipeline(self.db_path)

    def tearDown(self):
        self.pipeline.close()
        self.registry.close()
        self.tmp.cleanup()

    def test_01_all_sources_normalize_accurately_and_pass_real_stix2_validator(self):
        feodo_objs, feodo_stats = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=10, return_stats=True)
        rss_objs, rss_stats = normalize_sans_rss(SAMPLE_SANS_RSS, self.registry, limit=1, return_stats=True)
        kev_objs = normalize_cisa_kev_json(SAMPLE_CISA_KEV, self.registry, limit=10)
        taxii_objs = normalize_mitre_taxii(SAMPLE_MITRE_TAXII, limit=10)

        # Feodo: 1 publisher + 2 unique IP (198.51.100.10 birlestirildi, offline kayit Active degil, eksik tarih 2024 degil)
        self.assertEqual(feodo_stats["total_available"], 2)
        self.assertEqual(feodo_stats["skipped_invalid"], 1)
        indicators = [o for o in feodo_objs if o["type"] == "indicator"]
        self.assertEqual(len(indicators), 2)
        by_ip = {o["pattern"]: o for o in indicators}
        merged = by_ip["[ipv4-addr:value = '198.51.100.10']"]
        self.assertIn("443", merged["description"])
        self.assertIn("8443", merged["description"])
        self.assertIn("QakBot", merged["description"])
        self.assertIn("Emotet", merged["description"])
        self.assertIn("created_by_ref", merged)

        offline_ind = by_ip["[ipv4-addr:value = '203.0.113.25']"]
        self.assertNotIn("Active", offline_ind["description"])
        self.assertIn("c2_status=offline", offline_ind["description"])
        self.assertFalse(offline_ind["created"].startswith("2024-01-01"))

        # SANS RSS: limit=1 olsa bile 1 publisher + 1 report uretir, CISA yazmaz, CVE referansi ekler
        self.assertEqual(rss_stats["total_available"], 2)
        self.assertEqual(rss_stats["sampled_count"], 1)
        self.assertEqual(len(rss_objs), 2)
        report = [o for o in rss_objs if o["type"] == "report"][0]
        self.assertEqual(report["external_references"][0]["source_name"], "SANS Internet Storm Center")
        self.assertIn({"source_name": "cve", "external_id": "CVE-2026-12345"}, report["external_references"])
        self.assertIn("created_by_ref", report)

        # CISA KEV: eksik dateAdded icin 2024 uydurmaz
        vulns = [o for o in kev_objs if o["type"] == "vulnerability"]
        self.assertEqual(len(vulns), 2)
        no_date_v = [v for v in vulns if v["name"] == "CVE-2026-99999"][0]
        self.assertFalse(no_date_v["created"].startswith("2024-01-01"))

        # Tum nesneler gercek stix2-validator==3.3.2 ile 0 hata / 0 uyari gecmeli
        for obj in feodo_objs + rss_objs + kev_objs + taxii_objs:
            ok, issues = validate_stix_payload(obj)
            self.assertTrue(ok, f"STIX gecersiz ({obj.get('type')}): {issues}")
            self.assertEqual(issues, [], f"STIX uyarisi ({obj.get('type')}): {issues}")

    def test_02_local_versioning_advances_modified_and_external_stix_keeps_conflict(self):
        # 1) CISA KEV ilk normalizasyon
        kev_v1 = normalize_cisa_kev_json(SAMPLE_CISA_KEV, self.registry, limit=1)
        v1 = [o for o in kev_v1 if o["type"] == "vulnerability"][0]
        src_kev = SOURCES_BY_CODE["cisa_kev_api"]
        r1 = self.pipeline.ingest_pages(src_kev, build_pipeline_pages(kev_v1), src_kev.endpoint_url)
        self.assertEqual(r1["final_status"], "completed")

        # Artimli secim: limit=1 ile ikinci cagrida henuz gorulmemis CVE-2026-99999 onceliklendirilmeli
        kev_next = normalize_cisa_kev_json(SAMPLE_CISA_KEV, self.registry, limit=1)
        v_next = [o for o in kev_next if o["type"] == "vulnerability"][0]
        self.assertEqual(v_next["name"], "CVE-2026-99999")

        # Tum kayitlar goruldukce degismeyen CVE-2026-12345 -> ayni id, ayni created, ayni modified
        kev_same = normalize_cisa_kev_json(SAMPLE_CISA_KEV, self.registry, limit=2)
        v_same = [o for o in kev_same if o["type"] == "vulnerability" and o["name"] == "CVE-2026-12345"][0]
        self.assertEqual((v1["id"], v1["created"], v1["modified"]), (v_same["id"], v_same["created"], v_same["modified"]))

        # Sadece requiredAction degisince -> ayni id ve created, ILERLEYEN modified -> conflict DEGIL yeni surum
        mutated_kev = json.loads(SAMPLE_CISA_KEV.decode("utf-8"))
        mutated_kev["vulnerabilities"][0]["requiredAction"] = "Immediately isolate and patch."
        kev_v2 = normalize_cisa_kev_json(json.dumps(mutated_kev).encode("utf-8"), self.registry, limit=1)
        v2 = [o for o in kev_v2 if o["type"] == "vulnerability"][0]
        self.assertEqual(v1["id"], v2["id"])
        self.assertEqual(v1["created"], v2["created"])
        self.assertGreater(v2["modified"], v1["modified"])

        r2 = self.pipeline.ingest_pages(src_kev, build_pipeline_pages(kev_v2), src_kev.endpoint_url)
        self.assertEqual(r2["final_status"], "completed")
        self.assertEqual(r2["import"].get("imported"), 1)
        self.assertNotIn("conflict", r2["import"])

        # 2) Dis kaynak gercek STIX (MITRE): ayni stix_id + ayni modified, farkli icerik -> conflict korunmali
        src_mitre = SOURCES_BY_CODE["mitre_taxii"]
        mitre_objs = normalize_mitre_taxii(SAMPLE_MITRE_TAXII, limit=5)
        self.pipeline.ingest_pages(src_mitre, build_pipeline_pages(mitre_objs), src_mitre.endpoint_url)
        mutated_mitre = dict(mitre_objs[0])
        mutated_mitre["description"] = "Conflicting description for same version"
        r_conf = self.pipeline.ingest_pages(src_mitre, build_pipeline_pages([mutated_mitre]), src_mitre.endpoint_url)
        self.assertEqual(r_conf["final_status"], "failed")
        self.assertEqual(r_conf["import"], {"conflict": 1})

    def test_03_failed_status_exit_code_recovery_and_contracts(self):
        src = SOURCES_BY_CODE["feodo_osint"]
        # Tum girdiler gecersiz -> DB failed, ozet final_status='failed', exit code != 0
        bad_pages = build_pipeline_pages([{"type": "indicator", "spec_version": "2.1"}])
        r_bad = self.pipeline.ingest_pages(src, bad_pages, src.endpoint_url)
        self.assertEqual(r_bad["final_status"], "failed")
        self.assertEqual(compute_exit_code([{"source": src.code, "status": r_bad["final_status"]}]), 1)

        # Kesinti sonrasi yarim kalan is kurtarma: sayfa queued kalmis, ayni sayfa tekrar gelince eritilmeli
        objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=2)
        pages = build_pipeline_pages(objs)
        raw_text, digest, _ = pages[0]
        col = self.pipeline.collect_page(src, raw_text, digest, src.endpoint_url)
        self.assertEqual(col["status"], "queued")

        # Worker calismadan ayni sayfa tekrar geliyor -> already_queued ama bekleyen isler tamamlanmali
        r_rec = self.pipeline.ingest_pages(src, pages, src.endpoint_url)
        self.assertEqual(r_rec["pages"][0]["status"], "already_queued")
        self.assertEqual(r_rec["recovered"]["validated_stage"], len(objs))
        self.assertEqual(r_rec["recovered"]["imported_stage"], len(objs))
        self.assertEqual(r_rec["final_status"], "completed")

        # Ucuncu kez ayni sayfa -> no_changes ve son kontrol zamani guncellenmis olmali
        r_noop = self.pipeline.ingest_pages(src, pages, src.endpoint_url)
        self.assertEqual(r_noop["final_status"], "no_changes")
        self.assertEqual(compute_exit_code([{"source": src.code, "status": "no_changes"}]), 0)
        sync = self.pipeline.get_source_sync_state(src)
        self.assertIsNotNone(sync["last_success_check_at"])
        self.assertIsNotNone(sync["last_change_at"])

        # Zeynep'in sozlesmelerinden gecmeli
        src_meta = build_source_metadata(self.pipeline.db)
        pipe_meta = build_pipeline_summary(self.pipeline.db)
        self.assertEqual(src_meta["totals"]["sources"], len(SOURCES))
        self.assertIn("CTI KAYNAK IZLEME DURUMU", format_status_table(self.pipeline.db))
        self.assertEqual(pipe_meta["leases"], {"active": 0, "expired": 0})

    def test_04_atomic_lease_blocks_expired_empty_and_wrong_stage_writes(self):
        src = SOURCES_BY_CODE["feodo_osint"]
        objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=1)
        raw_text, digest, _ = build_pipeline_pages(objs)[0]
        self.pipeline.collect_page(src, raw_text, digest, src.endpoint_url)

        batch = self.pipeline.claim_validation(limit=1, lease_seconds=60)
        item = batch[0]
        # Bos token reddedilmeli
        with self.assertRaises(RuntimeError):
            self.pipeline.finish_validation(item["item_id"], "", True, [])

        # Lease suresini gecmis zamana cek -> finish_validation basarisiz olmali, olay yazmamali
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        self.pipeline.db.execute("UPDATE stix_ingestion_items SET lease_expires_at = ? WHERE id = ?", (past, item["item_id"]))
        before_events = self.pipeline.db.execute("SELECT COUNT(*) FROM service_events").fetchone()[0]
        with self.assertRaises(RuntimeError):
            self.pipeline.finish_validation(item["item_id"], item["token"], True, [])
        after_events = self.pipeline.db.execute("SELECT COUNT(*) FROM service_events").fetchone()[0]
        self.assertEqual(before_events, after_events)
        status_now = self.pipeline.db.execute("SELECT status FROM stix_ingestion_items WHERE id = ?", (item["item_id"],)).fetchone()[0]
        self.assertEqual(status_now, "queued")

        # Reclaim ile devralip dogrulamayi bitir
        reclaimed = self.pipeline.claim_validation(limit=1, lease_seconds=60)[0]
        self.pipeline.finish_validation(reclaimed["item_id"], reclaimed["token"], True, [])
        reclaim_cnt = self.pipeline.db.execute("SELECT COUNT(*) FROM service_events WHERE event_key = 'validate:reclaimed'").fetchone()[0]
        self.assertEqual(reclaim_cnt, 1)

        # Import asamasinda suresi dolmus lease -> imported_objects ve service_events yazmamali
        imp_item = self.pipeline.claim_import(limit=1, lease_seconds=60)[0]
        self.pipeline.db.execute("UPDATE stix_ingestion_items SET lease_expires_at = ? WHERE id = ?", (past, imp_item["item_id"]))
        before_imp = self.pipeline.db.execute("SELECT COUNT(*) FROM imported_objects").fetchone()[0]
        with self.assertRaises(RuntimeError):
            self.pipeline.finish_import(imp_item["item_id"], imp_item["token"])
        after_imp = self.pipeline.db.execute("SELECT COUNT(*) FROM imported_objects").fetchone()[0]
        self.assertEqual(before_imp, after_imp)

    def test_05_incremental_taxii_pagination_loop_guard_and_limit_validation(self):
        fake_time = [1000.0]

        def clock():
            return fake_time[0]

        def sleep(sec):
            fake_time[0] += sec

        gate = HostRateGate(self.rate_path, clock=clock, sleep=sleep)
        try:
            src = SOURCES_BY_CODE["mitre_taxii"]
            page1 = json.dumps({"more": True, "next": "cursor-2", "objects": json.loads(SAMPLE_MITRE_TAXII)["objects"]}).encode("utf-8")
            page2 = json.dumps({"more": False, "objects": json.loads(SAMPLE_MITRE_TAXII)["objects"]}).encode("utf-8")
            seen_urls = []

            def paged_opener(req, timeout, allow_redirects):
                seen_urls.append(req.full_url)
                body = page2 if "next=cursor-2" in req.full_url else page1
                return _FakeResp(body, url=req.full_url, ctype="application/taxii+json")

            client = SafeHttpClient(gate, opener_factory=paged_opener, clock=clock, sleep=sleep)
            r1 = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=1, force=True)
            self.assertEqual(r1[0]["status"], "completed")
            self.assertTrue(r1[0]["has_more"])
            self.assertEqual(self.pipeline.get_source_sync_state(src)["taxii_cursor"], "cursor-2")

            # Ikinci turda cursor-2 ile devam etmeli ve bitince cursor sifirlanmali
            r2 = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=1, force=True)
            self.assertFalse(r2[0]["has_more"])
            self.assertIn("next=cursor-2", seen_urls[1])
            self.assertIsNone(self.pipeline.get_source_sync_state(src)["taxii_cursor"])

            # Sonsuz dongu korumasi: ayni next token tekrar donerse hata vermeli
            def loop_opener(req, timeout, allow_redirects):
                loop_body = json.dumps({"more": True, "next": "same-tok", "objects": json.loads(SAMPLE_MITRE_TAXII)["objects"]}).encode("utf-8")
                return _FakeResp(loop_body, url=req.full_url, ctype="application/taxii+json")

            loop_client = SafeHttpClient(gate, opener_factory=loop_opener, clock=clock, sleep=sleep)
            with self.assertRaises(RuntimeError):
                MitreTaxiiAdapter(src).collect(loop_client, self.registry, limit=1, cursor="same-tok", max_pages=2)
        finally:
            gate.close()

        # Negatif/sifir limit CLI seviyesinde reddedilmeli
        with self.assertRaises(SystemExit):
            parse_args(["--once", "--limit", "0"])

    def test_06_export_stix_array_raw_evidence_and_source_guards(self):
        # Yerel ID'ler PostgreSQL 1..4 ile cakismamali
        self.assertTrue(all(s.id >= 100 for s in SOURCES))
        self.assertEqual(resolve_source("cisa_rss").code, "sans_isc_rss")

        # MITRE (redistribution_allowed=False) ve Feodo (redistribution_allowed=True) ekle
        mitre_src = SOURCES_BY_CODE["mitre_taxii"]
        feodo_src = SOURCES_BY_CODE["feodo_osint"]
        mitre_objs = normalize_mitre_taxii(SAMPLE_MITRE_TAXII, limit=5)
        feodo_objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=2)

        m_raw, m_dig, m_cnt = build_pipeline_pages(mitre_objs)[0]
        f_raw, f_dig, f_cnt = build_pipeline_pages(feodo_objs)[0]
        m_ev = RawFetchEvidence(mitre_src.endpoint_url, 200, 1, "raw_mitre_sha", 123, b"")
        f_ev = RawFetchEvidence(feodo_src.endpoint_url, 200, 1, "raw_feodo_sha", len(SAMPLE_FEODO_CSV), SAMPLE_FEODO_CSV)

        self.pipeline.ingest_pages(mitre_src, [PagePayload(m_raw, m_dig, m_cnt, m_ev)], mitre_src.endpoint_url)
        self.pipeline.ingest_pages(feodo_src, [PagePayload(f_raw, f_dig, f_cnt, f_ev)], feodo_src.endpoint_url)

        exported, summary = self.pipeline.export_stix_objects(only_redistributable=True)
        self.assertIsInstance(exported, list)
        self.assertTrue(all(isinstance(item, dict) and "type" in item and "id" in item for item in exported))
        self.assertEqual(summary["total_exported"], len(feodo_objs))
        self.assertNotIn("mitre_taxii", summary["by_source"])
        self.assertEqual(summary["excluded_non_redistributable"].get("mitre_taxii"), 1)

        # Ham kanit ayri tabloda ve MITRE icin raw_content=NULL olmali
        ev_rows = self.pipeline.db.execute("SELECT raw_sha256, normalized_sha256, raw_content FROM raw_fetch_evidence ORDER BY id").fetchall()
        self.assertEqual(len(ev_rows), 2)
        self.assertEqual(ev_rows[0]["raw_sha256"], "raw_mitre_sha")
        self.assertIsNone(ev_rows[0]["raw_content"])
        self.assertEqual(ev_rows[1]["raw_sha256"], "raw_feodo_sha")
        self.assertIsNotNone(ev_rows[1]["raw_content"])

        # PostgresRpcBridge yanlis kaynak kodunu reddetmeli
        bridge = PostgresRpcBridge(conn=None)
        with self.assertRaises(ValueError):
            bridge.collect_taxii_page(f_raw, f_dig, source_code="feodo_osint")

    def test_07_http_retry_rate_limit_and_empty_valid_source(self):
        fake_time = [1000.0]
        sleeps = []

        def clock():
            return fake_time[0]

        def sleep(sec):
            sleeps.append(sec)
            fake_time[0] += sec

        gate = HostRateGate(self.rate_path, clock=clock, sleep=sleep)
        try:
            calls = {"n": 0}

            def flaky_opener(req, timeout, allow_redirects):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise HTTPError(req.full_url, 503, "Busy", Message(), None)
                if calls["n"] == 2:
                    raise URLError("temporary dns error")
                return _FakeResp(b'{"ok":true}', url=req.full_url)

            client = SafeHttpClient(gate, opener_factory=flaky_opener, clock=clock, sleep=sleep)
            res = client.get("https://example.test/api", min_interval_sec=1, cooldown_sec=5)
            self.assertEqual(res.status, 200)
            self.assertEqual(res.attempts, 3)

            def rate_limited_opener(req, timeout, allow_redirects):
                hdrs = Message()
                hdrs["Retry-After"] = "1200"
                raise HTTPError(req.full_url, 429, "Too Many Requests", hdrs, None)

            client_429 = SafeHttpClient(gate, opener_factory=rate_limited_opener, clock=clock, sleep=sleep)
            with self.assertRaises(RateLimitStop):
                client_429.get("https://ratelimit.test/api", min_interval_sec=1, cooldown_sec=10)

            # Gecerli bos kaynak -> empty_valid, failed degil ve interval beklemesine girer
            empty_client = SafeHttpClient(
                gate,
                opener_factory=lambda req, timeout, allow_redirects: _FakeResp(b"# Feodo Tracker IP Blocklist\n", url=req.full_url),
                clock=clock,
                sleep=sleep,
            )
            src = SOURCES_BY_CODE["feodo_osint"]
            now = datetime.now(timezone.utc)
            res_empty = run_cycle(self.pipeline, empty_client, self.registry, sources=[src], limit=5, force=False, now_dt=now)
            self.assertEqual(res_empty[0]["status"], "empty_valid")
            self.assertEqual(compute_exit_code(res_empty), 0)
            self.assertFalse(is_source_due(self.pipeline, src, now + timedelta(minutes=5), force=False))
            self.assertTrue(is_source_due(self.pipeline, src, now + timedelta(minutes=src.fetch_interval_minutes + 1), force=False))
        finally:
            gate.close()


    def test_08_invalid_formats_fail_and_taxii_overflow_blocks_cursor(self):
        # 1) Hatali JSON, HTML/XML ve bozuk CSV empty_valid degil hata uretmeli
        with self.assertRaises(ValueError):
            normalize_cisa_kev_json(b"{bozuk-json", self.registry, limit=5)
        with self.assertRaises(ValueError):
            normalize_cisa_kev_json(b'{"other_key": []}', self.registry, limit=5)
        with self.assertRaises(ValueError):
            normalize_sans_rss(b"<html><body>Not RSS</body></html>", self.registry, limit=5)
        with self.assertRaises(ValueError):
            normalize_sans_rss(b"<svg><circle r='5'/></svg>", self.registry, limit=5)
        with self.assertRaises(ValueError):
            normalize_feodo_csv(b"<html><body>403 Forbidden</body></html>", self.registry, limit=5)
        with self.assertRaises(ValueError):
            normalize_feodo_csv(b"kolon1,kolon2\n198.51.100.10,443\n", self.registry, limit=5)

        # 2) TAXII limitten fazla nesne donerse veri kaybi yerine hata vermeli ve cursor ilerlememeli
        gate = HostRateGate(self.rate_path, clock=lambda: 2000.0, sleep=lambda sec: None)
        try:
            src = SOURCES_BY_CODE["mitre_taxii"]
            two_objs = [
                json.loads(SAMPLE_MITRE_TAXII)["objects"][0],
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": "attack-pattern--01a5a209-b94c-450b-b7f9-946497d91056",
                    "created": "2020-01-01T00:00:00.000Z",
                    "modified": "2024-01-01T00:00:00.000Z",
                    "name": "Second Technique",
                },
            ]
            overflow_body = json.dumps({"more": True, "next": "cursor-should-not-save", "objects": two_objs}).encode("utf-8")
            client = SafeHttpClient(
                gate,
                opener_factory=lambda req, timeout, allow_redirects: _FakeResp(overflow_body, url=req.full_url, ctype="application/taxii+json"),
                clock=lambda: 2000.0,
                sleep=lambda sec: None,
            )
            res = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=1, force=True)
            self.assertEqual(res[0]["status"], "failed")
            self.assertIsNone(self.pipeline.get_source_sync_state(src)["taxii_cursor"])

            # 3) batch.pages bos (empty_valid) iken bile suresi dolmus/bekleyen isler kurtarilmali
            feodo_src = SOURCES_BY_CODE["feodo_osint"]
            objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=1)
            raw_text, digest, _ = build_pipeline_pages(objs)[0]
            self.pipeline.collect_page(feodo_src, raw_text, digest, feodo_src.endpoint_url)
            claimed = self.pipeline.claim_validation(limit=1, lease_seconds=60)[0]
            past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
            self.pipeline.db.execute("UPDATE stix_ingestion_items SET lease_expires_at = ? WHERE id = ?", (past, claimed["item_id"]))

            empty_feodo_client = SafeHttpClient(
                gate,
                opener_factory=lambda req, timeout, allow_redirects: _FakeResp(b"# Feodo Tracker IP Blocklist\n", url=req.full_url),
                clock=lambda: 2050.0,
                sleep=lambda sec: None,
            )
            r_empty_rec = run_cycle(self.pipeline, empty_feodo_client, self.registry, sources=[feodo_src], limit=5, force=True)
            self.assertEqual(r_empty_rec[0]["status"], "empty_valid")
            self.assertEqual(r_empty_rec[0]["recovered"]["validated_stage"], 2)
            self.assertEqual(r_empty_rec[0]["recovered"]["imported_stage"], 2)
        finally:
            gate.close()


    def test_09_nvd_pagination_and_incremental_last_mod(self):
        now_box = [5000.0]
        def clock():
            return now_box[0]
        def fake_sleep(sec):
            if sec and sec > 0:
                now_box[0] += float(sec) + 1.0

        gate = HostRateGate(self.rate_path, clock=clock, sleep=fake_sleep)
        try:
            src = SOURCES_BY_CODE["nvd_api"]
            seen_urls = []

            def make_cve(cve_id, desc):
                return {
                    "cve": {
                        "id": cve_id,
                        "published": "2026-12-01T00:00:00.000Z",
                        "lastModified": "2026-12-10T00:00:00.000Z",
                        "descriptions": [{"lang": "en", "value": desc}],
                    }
                }

            page_map = {
                "0": {"startIndex": 0, "totalResults": 3, "vulnerabilities": [make_cve("CVE-2026-10001", "First CVE")]},
                "1": {"startIndex": 1, "totalResults": 3, "vulnerabilities": [make_cve("CVE-2026-10002", "Second CVE")]},
                "2": {"startIndex": 2, "totalResults": 3, "vulnerabilities": [make_cve("CVE-2026-10003", "Third CVE")]},
            }

            def nvd_opener(req, timeout, allow_redirects):
                seen_urls.append(req.full_url)
                if "lastModStartDate=" in req.full_url:
                    body = json.dumps({"startIndex": 0, "totalResults": 0, "vulnerabilities": []}).encode("utf-8")
                    return _FakeResp(body, url=req.full_url, ctype="application/json")
                idx_val = "0"
                if "startIndex=1" in req.full_url:
                    idx_val = "1"
                elif "startIndex=2" in req.full_url:
                    idx_val = "2"
                body = json.dumps(page_map[idx_val]).encode("utf-8")
                return _FakeResp(body, url=req.full_url, ctype="application/json")

            client = SafeHttpClient(gate, opener_factory=nvd_opener, clock=clock, sleep=fake_sleep)

            # 1. tur: max_pages=1 -> startIndex=0 alir, sayfalama bitmedigi icin last_mod_end henuz yazilmaz
            r1 = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=1, force=True)
            self.assertEqual(r1[0]["status"], "completed")
            st1 = self.pipeline.get_source_sync_state(src)
            self.assertEqual(st1["nvd_start_index"], 1)
            self.assertIsNone(st1["nvd_last_mod_end"])

            # Cooldown penceresini gecir ki r2 beklemeden ilerlesin
            now_box[0] += 120.0

            # 2. tur: max_pages=2 -> ayni filtresiz katalogdan devam eder, bitince 0'a sifirlar ve last_mod_end yazar
            r2 = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=2, force=True)
            self.assertEqual(r2[0]["status"], "completed")
            self.assertTrue(any("startIndex=1" in u for u in seen_urls))
            self.assertTrue(any("startIndex=2" in u for u in seen_urls))
            self.assertFalse(any("lastModStartDate=" in u for u in seen_urls))
            st2 = self.pipeline.get_source_sync_state(src)
            self.assertEqual(st2["nvd_start_index"], 0)
            self.assertIsNotNone(st2["nvd_last_mod_end"])

            # 3. tur: tam katalog bittikten sonra artimli lastModStartDate/lastModEndDate penceresi gonderilir
            now_box[0] += 120.0
            r3 = run_cycle(self.pipeline, client, self.registry, sources=[src], limit=1, max_pages=1, force=True)
            self.assertEqual(r3[0]["status"], "empty_valid")
            self.assertIn("lastModStartDate=", seen_urls[-1])
            self.assertIn("lastModEndDate=", seen_urls[-1])

            imported_cves = {
                json.loads(r["payload"])["name"]
                for r in self.pipeline.db.execute(
                    "SELECT payload FROM imported_objects WHERE object_type = 'vulnerability'"
                ).fetchall()
            }
            self.assertEqual(imported_cves, {"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003"})
        finally:
            gate.close()



    def test_10_nvd_window_end_persists_and_stays_fixed_across_pages(self):
        from datetime import datetime, timedelta, timezone
        from urllib.parse import parse_qs, urlsplit
        from .http_client import FetchResult

        src = SOURCES_BY_CODE["nvd_api"]
        t1 = datetime(2026, 2, 1, 10, 0, 0, tzinfo=timezone.utc)
        t2 = t1 + timedelta(hours=3)
        self.pipeline.save_nvd_sync_state(src, 0, "2026-01-01T00:00:00.000Z")

        queries = []
        ids = ["CVE-2026-20001", "CVE-2026-20002"]

        class _Client:
            def get(self, url, **kw):
                q = parse_qs(urlsplit(url).query)
                queries.append(q)
                idx = int(q["startIndex"][0])
                cve_id = ids[idx]
                body = {
                    "startIndex": idx,
                    "resultsPerPage": 1,
                    "totalResults": 2,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": cve_id,
                                "published": "2026-01-10T00:00:00.000Z",
                                "lastModified": "2026-01-15T00:00:00.000Z",
                                "descriptions": [{"lang": "en", "value": f"Desc {cve_id}"}],
                            }
                        }
                    ],
                }
                return FetchResult(json.dumps(body).encode("utf-8"), 200, url, {"Content-Type": "application/json"}, 1)

        r1 = run_cycle(self.pipeline, _Client(), self.registry, sources=[src], limit=1, max_pages=1, force=True, now_dt=t1)
        self.assertEqual(r1[0]["status"], "completed")
        st1 = self.pipeline.get_source_sync_state(src)
        self.assertEqual(st1["nvd_start_index"], 1)
        self.assertEqual(st1["nvd_last_mod_end"], "2026-01-01T00:00:00.000Z")
        self.assertEqual(st1["nvd_window_end"], "2026-02-01T10:00:00.000Z")

        r2 = run_cycle(self.pipeline, _Client(), self.registry, sources=[src], limit=1, max_pages=1, force=True, now_dt=t2)
        self.assertEqual(r2[0]["status"], "completed")
        self.assertEqual(queries[0]["lastModStartDate"][0], queries[1]["lastModStartDate"][0])
        self.assertEqual(queries[0]["lastModEndDate"][0], queries[1]["lastModEndDate"][0])
        self.assertEqual(queries[1]["lastModEndDate"][0], "2026-02-01T10:00:00.000Z")

        st2 = self.pipeline.get_source_sync_state(src)
        self.assertEqual(st2["nvd_start_index"], 0)
        self.assertEqual(st2["nvd_last_mod_end"], "2026-02-01T10:00:00.000Z")
        self.assertIsNone(st2["nvd_window_end"])

    def test_11_partial_and_running_do_not_advance_nvd_or_taxii_cursor(self):
        from unittest.mock import patch
        from .http_client import FetchResult

        taxii_src = SOURCES_BY_CODE["mitre_taxii"]
        nvd_src = SOURCES_BY_CODE["nvd_api"]
        self.pipeline.save_taxii_cursor(taxii_src, "cursor-initial", True)
        self.pipeline.save_nvd_sync_state(nvd_src, 0, "2026-01-01T00:00:00.000Z", None)

        class _Client:
            def get(self, url, **kw):
                if "nvd.nist.gov" in url:
                    body = {
                        "startIndex": 0,
                        "resultsPerPage": 1,
                        "totalResults": 3,
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2026-30001",
                                    "published": "2026-01-05T00:00:00.000Z",
                                    "lastModified": "2026-01-06T00:00:00.000Z",
                                    "descriptions": [{"lang": "en", "value": "Partial test"}],
                                }
                            }
                        ],
                    }
                    hdrs = {"Content-Type": "application/json"}
                else:
                    body = {
                        "more": True,
                        "next": "cursor-should-not-save",
                        "objects": [
                            {
                                "type": "attack-pattern",
                                "spec_version": "2.1",
                                "id": "attack-pattern--00000000-0000-4000-8000-000000000011",
                                "created": "2026-01-01T00:00:00.000Z",
                                "modified": "2026-01-01T00:00:00.000Z",
                                "name": "Partial Guard Technique",
                            }
                        ],
                    }
                    hdrs = {"Content-Type": "application/taxii+json;version=2.1"}
                return FetchResult(json.dumps(body).encode("utf-8"), 200, url, hdrs, 1)

        for status_name in ("partial", "running"):
            fake_outcome = {
                "final_status": status_name,
                "run_ids": [1],
                "run_statuses": [status_name],
                "pages": 1,
                "validation": {"processed": 0},
                "import": {"processed": 0},
                "recovered": {"validated_stage": 0, "imported_stage": 0},
            }
            with patch.object(self.pipeline, "ingest_pages", return_value=fake_outcome):
                res = run_cycle(
                    self.pipeline,
                    _Client(),
                    self.registry,
                    sources=[taxii_src, nvd_src],
                    limit=1,
                    max_pages=1,
                    force=True,
                )
            self.assertEqual([r["status"] for r in res], [status_name, status_name])
            st_taxii = self.pipeline.get_source_sync_state(taxii_src)
            st_nvd = self.pipeline.get_source_sync_state(nvd_src)
            self.assertEqual(st_taxii["taxii_cursor"], "cursor-initial")
            self.assertEqual(st_nvd["nvd_start_index"], 0)
            self.assertEqual(st_nvd["nvd_last_mod_end"], "2026-01-01T00:00:00.000Z")
            self.assertIsNone(st_nvd["nvd_window_end"])

    def test_12_nvd_bad_start_index_missing_total_duplicate_cve_and_invalid_record_block_progress(self):
        from .http_client import FetchResult

        src = SOURCES_BY_CODE["nvd_api"]
        good_cve = {
            "cve": {
                "id": "CVE-2026-40001",
                "published": "2026-01-01T00:00:00.000Z",
                "lastModified": "2026-01-02T00:00:00.000Z",
                "descriptions": [{"lang": "en", "value": "Valid CVE"}],
            }
        }
        bad_cases = [
            ("wrong_start_index", [{"startIndex": 99, "totalResults": 2, "vulnerabilities": [good_cve]}], 1, 1),
            ("missing_total_results", [{"startIndex": 0, "vulnerabilities": [good_cve]}], 1, 1),
            ("intra_page_dup_cve", [{"startIndex": 0, "totalResults": 2, "vulnerabilities": [good_cve, good_cve]}], 2, 1),
            ("invalid_cve_record", [{"startIndex": 0, "totalResults": 2, "vulnerabilities": [good_cve, {"cve": {"id": "BAD"}}]}], 2, 1),
            (
                "cross_page_dup_cve",
                [
                    {"startIndex": 0, "totalResults": 2, "vulnerabilities": [good_cve]},
                    {"startIndex": 1, "totalResults": 2, "vulnerabilities": [good_cve]},
                ],
                1,
                2,
            ),
        ]

        for label, pages, lim, mp in bad_cases:
            with self.subTest(case=label):
                self.pipeline.save_nvd_sync_state(src, 0, "2026-01-01T00:00:00.000Z", None)
                call_idx = [0]

                class _Client:
                    def get(self, url, **kw):
                        body = pages[min(call_idx[0], len(pages) - 1)]
                        call_idx[0] += 1
                        return FetchResult(json.dumps(body).encode("utf-8"), 200, url, {"Content-Type": "application/json"}, 1)

                r = run_cycle(self.pipeline, _Client(), self.registry, sources=[src], limit=lim, max_pages=mp, force=True)
                self.assertEqual(r[0]["status"], "failed")
                st = self.pipeline.get_source_sync_state(src)
                self.assertEqual(st["nvd_start_index"], 0)
                self.assertEqual(st["nvd_last_mod_end"], "2026-01-01T00:00:00.000Z")
                self.assertIsNone(st["nvd_window_end"])

    def test_13_nvd_legacy_offset_without_window_end_resets_to_zero(self):
        from urllib.parse import parse_qs, urlsplit
        from .http_client import FetchResult

        src = SOURCES_BY_CODE["nvd_api"]
        self.pipeline.save_nvd_sync_state(src, 2, "2026-01-01T00:00:00.000Z", None)

        seen_starts = []

        class _Client:
            def get(self, url, **kw):
                q = parse_qs(urlsplit(url).query)
                idx = int(q["startIndex"][0])
                seen_starts.append(idx)
                body = {
                    "startIndex": idx,
                    "resultsPerPage": 1,
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2026-50001",
                                "published": "2026-01-05T00:00:00.000Z",
                                "lastModified": "2026-01-06T00:00:00.000Z",
                                "descriptions": [{"lang": "en", "value": "Legacy offset recovery"}],
                            }
                        }
                    ],
                }
                return FetchResult(json.dumps(body).encode("utf-8"), 200, url, {"Content-Type": "application/json"}, 1)

        r = run_cycle(self.pipeline, _Client(), self.registry, sources=[src], limit=1, max_pages=1, force=True)
        self.assertEqual(r[0]["status"], "completed")
        self.assertEqual(seen_starts, [0])
        st = self.pipeline.get_source_sync_state(src)
        self.assertEqual(st["nvd_start_index"], 0)
        self.assertIsNone(st["nvd_window_end"])


if __name__ == "__main__":
    unittest.main(verbosity=2)