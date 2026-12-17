"""Otomatik veri toplama modulu icin birim, dogrulama, tekrar, hata ve sozlesme testleri."""
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError

from .config import SOURCES, SOURCES_BY_CODE
from .http_client import HostRateGate, HttpFetchError, RateLimitStop, SafeHttpClient
from .monitor import build_pipeline_summary, build_source_metadata, format_status_table
from .normalizer import (
    StableUuidV4Registry,
    build_pipeline_pages,
    normalize_cisa_kev_json,
    normalize_cisa_rss,
    normalize_feodo_csv,
    normalize_mitre_taxii,
)
from .pipeline import LocalStagingPipeline, validate_stix_payload
from .scheduler import is_source_due

SAMPLE_FEODO_CSV = b"""# Feodo Tracker IP Blocklist
first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2026-12-10 08:15:00,198.51.100.10,443,online,2026-12-15,QakBot
2026-12-11 09:00:00,203.0.113.25,8080,online,2026-12-16,Pikabot
2026-12-11 09:00:00,bozuk-ip,80,online,2026-12-16,Invalid
"""

SAMPLE_CISA_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>CISA Advisories</title>
  <item>
    <title>CISA Releases Critical Security Advisory</title>
    <link>https://www.cisa.gov/news-events/alerts/2026/12/15/example-advisory</link>
    <guid>https://www.cisa.gov/news-events/alerts/2026/12/15/example-advisory</guid>
    <pubDate>Tue, 15 Dec 2026 12:00:00 +0000</pubDate>
    <description>&lt;p&gt;Critical remote code execution advisory for network appliances.&lt;/p&gt;</description>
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
            }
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

    def test_01_all_sources_normalize_and_pass_real_stix2_validator(self):
        feodo_objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=10)
        rss_objs = normalize_cisa_rss(SAMPLE_CISA_RSS, self.registry, limit=10)
        kev_objs = normalize_cisa_kev_json(SAMPLE_CISA_KEV, self.registry, limit=10)
        taxii_objs = normalize_mitre_taxii(SAMPLE_MITRE_TAXII, limit=10)

        self.assertEqual(len(feodo_objs), 2)
        self.assertEqual(len(rss_objs), 2)  # 1 identity + 1 report
        self.assertEqual(len(kev_objs), 1)
        self.assertEqual(len(taxii_objs), 1)

        for obj in feodo_objs + rss_objs + kev_objs + taxii_objs:
            ok, issues = validate_stix_payload(obj)
            self.assertTrue(ok, f"STIX gecersiz ({obj.get('type')}): {issues}")
            self.assertEqual(issues, [], f"STIX uyarisi olustu ({obj.get('type')}): {issues}")

    def test_02_pipeline_validation_deduplication_conflict_and_contracts(self):
        src = SOURCES_BY_CODE["feodo_osint"]
        objs = normalize_feodo_csv(SAMPLE_FEODO_CSV, self.registry, limit=10)
        pages = build_pipeline_pages(objs)

        # 1. calisma: 2 yeni nesne imported
        r1 = self.pipeline.ingest_pages(src, pages, src.endpoint_url)
        self.assertEqual(r1["pages"][0]["status"], "queued")
        self.assertEqual(r1["validation"], {"validated": 2})
        self.assertEqual(r1["import"], {"imported": 2})

        # 2. calisma (birebir ayni sayfa): collector seviyesinde already_queued
        r2 = self.pipeline.ingest_pages(src, pages, src.endpoint_url)
        self.assertEqual(r2["pages"][0]["status"], "already_queued")
        self.assertEqual(r2["import"], {})

        # 3. calisma (ayni nesne + gecersiz bos nesne -> farkli sayfa hash'i):
        # 1 duplicate + 1 rejected -> run status partial
        mixed_pages = build_pipeline_pages([objs[0], {"type": "indicator", "spec_version": "2.1"}])
        r3 = self.pipeline.ingest_pages(src, mixed_pages, src.endpoint_url)
        self.assertEqual(r3["validation"], {"validated": 1, "rejected": 1})
        self.assertEqual(r3["import"], {"duplicate": 1})

        # 4. calisma (ayni stix_id + ayni modified, farkli aciklama -> conflict)
        mutated = dict(objs[0])
        mutated["description"] = "Degistirilmis tehdit aciklamasi"
        conflict_pages = build_pipeline_pages([mutated])
        r4 = self.pipeline.ingest_pages(src, conflict_pages, src.endpoint_url)
        self.assertEqual(r4["validation"], {"validated": 1})
        self.assertEqual(r4["import"], {"conflict": 1})

        # Zeynep'in mevcut API sozlesmelerinden gecmeli
        src_meta = build_source_metadata(self.pipeline.db)
        pipe_meta = build_pipeline_summary(self.pipeline.db)
        self.assertEqual(src_meta["totals"]["sources"], len(SOURCES))
        self.assertEqual(src_meta["totals"]["runs"], 3)
        self.assertEqual(pipe_meta["candidate_status"]["imported"], 2)
        self.assertEqual(pipe_meta["candidate_status"]["duplicate"], 1)
        self.assertEqual(pipe_meta["candidate_status"]["rejected"], 1)
        self.assertEqual(pipe_meta["candidate_status"]["conflict"], 1)
        self.assertEqual(pipe_meta["conflict_status"]["open"], 1)
        self.assertIn("CTI KAYNAK IZLEME DURUMU", format_status_table(self.pipeline.db))

    def test_03_http_retry_backoff_and_rate_limit(self):
        fake_time = [1000.0]
        sleeps = []

        def clock():
            return fake_time[0]

        def sleep(sec):
            sleeps.append(sec)
            fake_time[0] += sec

        gate = HostRateGate(self.rate_path, clock=clock, sleep=sleep)
        try:
            # 1) 503 + ag hatasi -> 3. denemede basari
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
            self.assertTrue(len(sleeps) >= 2)

            # 2) HTTP 429 + uzun Retry-After -> RateLimitStop
            def rate_limited_opener(req, timeout, allow_redirects):
                hdrs = Message()
                hdrs["Retry-After"] = "1200"
                raise HTTPError(req.full_url, 429, "Too Many Requests", hdrs, None)

            client_429 = SafeHttpClient(gate, opener_factory=rate_limited_opener, clock=clock, sleep=sleep)
            with self.assertRaises(RateLimitStop):
                client_429.get("https://ratelimit.test/api", min_interval_sec=1, cooldown_sec=10)

            # 3) HTTP 404 -> yeniden denemeden kalici HttpFetchError
            def not_found_opener(req, timeout, allow_redirects):
                raise HTTPError(req.full_url, 404, "Not Found", Message(), None)

            client_404 = SafeHttpClient(gate, opener_factory=not_found_opener, clock=clock, sleep=sleep)
            with self.assertRaises(HttpFetchError):
                client_404.get("https://missing.test/api", min_interval_sec=1, cooldown_sec=5)
        finally:
            gate.close()

    def test_04_scheduler_interval_and_failed_run_tracking(self):
        src = SOURCES_BY_CODE["cisa_kev_api"]
        now = datetime.now(timezone.utc)
        self.assertTrue(is_source_due(self.pipeline, src, now, force=False))

        self.pipeline.record_failed_run(src, "Baglanti zaman asimi")
        self.assertFalse(is_source_due(self.pipeline, src, now + timedelta(minutes=5), force=False))
        self.assertTrue(is_source_due(self.pipeline, src, now + timedelta(minutes=5), force=True))
        self.assertTrue(is_source_due(self.pipeline, src, now + timedelta(minutes=src.fetch_interval_minutes + 1), force=False))


if __name__ == "__main__":
    unittest.main(verbosity=2)