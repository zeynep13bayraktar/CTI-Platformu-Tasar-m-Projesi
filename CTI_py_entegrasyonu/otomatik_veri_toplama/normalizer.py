"""Ham OSINT, RSS, API ve TAXII verilerini katı STIX 2.1 formatina donusturme modulu."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from .config import MAX_PAGE_OBJECTS

STIX_SPEC_VERSION = "2.1"
HTML_TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_text(obj) -> str:
    return canonical_json_bytes(obj).decode("utf-8")


def strict_json_loads(raw_bytes: bytes):
    """Zeynep'in taxii_format.py kurallariyla birebir ayni sikilikta JSON ayristirici."""

    def unique_pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Tekrarlayan JSON anahtari: {k}")
            out[k] = v
        return out

    def reject_constant(_):
        raise ValueError("Gecersiz JSON sayisal sabiti (NaN/Infinity)")

    return json.loads(
        raw_bytes.decode("utf-8-sig"),
        object_pairs_hook=unique_pairs,
        parse_constant=reject_constant,
    )


def utc_now_stix() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def format_stix_timestamp(raw_value, fallback: str = "2024-01-01T00:00:00.000Z") -> str:
    """Cesitli tarih bicimlerini STIX 2.1 milisaniyeli UTC formatina cevirir."""
    if not raw_value:
        return fallback
    text = str(raw_value).strip()
    if not text:
        return fallback

    # 1) YYYY-MM-DD
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return f"{text}T00:00:00.000Z"

    # 2) YYYY-MM-DD HH:MM:SS
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", text):
        return text.replace(" ", "T") + ".000Z"

    # 3) ISO 8601
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    except ValueError:
        pass

    # 4) RFC 2822 (RSS pubDate)
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    except (ValueError, TypeError):
        return fallback


def version_key(obj: dict) -> str:
    """Zeynep'in taxii_format.py version_key formatiyla uyumlu surum anahtari."""
    val = obj.get("modified")
    if not isinstance(val, str):
        return "@unversioned"
    return re.sub(r"\.0+Z$", "Z", re.sub(r"(\.[0-9]*[1-9])0+Z$", r"\1Z", val))


def clean_text(text: str, max_len: int = 1500) -> str:
    stripped = HTML_TAG_RE.sub(" ", text or "")
    normalized = WS_RE.sub(" ", stripped).strip()
    return normalized[:max_len]


class StableUuidV4Registry:
    """
    Her (kaynak, dis_anahtar, stix_tipi) icin gercek UUIDv4 uretir ve SQLite'ta saklar.
    Boylece hem stix2-validator UUIDv4 uyarisi uretmez hem de tekrarlanan cekimlerde
    ayni kayit ayni STIX ID ile esleserek duplicate kontrolunden gecer.
    """

    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path), timeout=10)
        self.db.execute("PRAGMA synchronous=FULL")
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS stix_id_registry ("
                "source_code TEXT NOT NULL, "
                "external_key TEXT NOT NULL, "
                "stix_type TEXT NOT NULL, "
                "stix_id TEXT NOT NULL UNIQUE, "
                "PRIMARY KEY (source_code, external_key, stix_type))"
            )

    def close(self):
        self.db.close()

    def get_or_create(self, source_code: str, external_key: str, stix_type: str) -> str:
        row = self.db.execute(
            "SELECT stix_id FROM stix_id_registry "
            "WHERE source_code = ? AND external_key = ? AND stix_type = ?",
            (source_code, external_key, stix_type),
        ).fetchone()
        if row:
            return row[0]
        new_id = f"{stix_type}--{uuid.uuid4()}"
        with self.db:
            self.db.execute(
                "INSERT INTO stix_id_registry VALUES (?, ?, ?, ?)",
                (source_code, external_key, stix_type, new_id),
            )
        return new_id


def build_pipeline_pages(objects: list, page_size: int = MAX_PAGE_OBJECTS) -> list:
    """
    Nesne listesini Collector RPC'nin bekledigi 1..100 nesnelik zarflara boler.
    Her eleman: (raw_json_text, sha256_hex, object_count)
    """
    if not 1 <= page_size <= MAX_PAGE_OBJECTS:
        raise ValueError(f"page_size 1 ile {MAX_PAGE_OBJECTS} arasinda olmalidir.")
    pages = []
    for idx in range(0, len(objects), page_size):
        chunk = objects[idx : idx + page_size]
        if not chunk:
            continue
        envelope = {"objects": chunk, "more": False}
        raw_text = canonical_json_text(envelope)
        digest = sha256_hex(raw_text.encode("utf-8"))
        pages.append((raw_text, digest, len(chunk)))
    return pages


def normalize_feodo_csv(raw_bytes: bytes, registry: StableUuidV4Registry, limit: int = 10) -> list:
    """abuse.ch Feodo Tracker CSV -> STIX 2.1 indicator nesneleri."""
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    data_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not data_lines:
        return []

    records = []
    first_lower = data_lines[0].lower()
    if "dst_ip" in first_lower or "ip" in first_lower:
        reader = csv.DictReader(io.StringIO("\n".join(data_lines)))
        for row in reader:
            cleaned = {str(k).strip().strip('"').lower(): str(v).strip().strip('"') for k, v in row.items() if k}
            ip_val = cleaned.get("dst_ip") or cleaned.get("ip_address") or cleaned.get("ip")
            if not ip_val:
                continue
            records.append(
                {
                    "ip": ip_val,
                    "port": cleaned.get("dst_port", ""),
                    "malware": cleaned.get("malware", "Botnet C2"),
                    "first_seen": cleaned.get("first_seen") or cleaned.get("first_seen_utc"),
                    "last_online": cleaned.get("last_online"),
                }
            )
    else:
        for ln in data_lines:
            parts = [p.strip().strip('"') for p in ln.split(",")]
            if parts:
                records.append({"ip": parts[0], "port": "", "malware": "Botnet C2", "first_seen": "", "last_online": ""})

    objects = []
    seen_ips = set()
    for rec in records:
        if len(objects) >= limit:
            break
        try:
            ip_str = str(ipaddress.IPv4Address(rec["ip"]))
        except ValueError:
            continue
        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)

        created = format_stix_timestamp(rec.get("first_seen"), fallback="2024-01-01T00:00:00.000Z")
        modified = format_stix_timestamp(rec.get("last_online"), fallback=created)
        if modified < created:
            modified = created

        malware_name = rec.get("malware") or "Botnet C2"
        port_info = f" (port {rec['port']})" if rec.get("port") else ""
        stix_id = registry.get_or_create("feodo_osint", ip_str, "indicator")
        objects.append(
            {
                "type": "indicator",
                "spec_version": STIX_SPEC_VERSION,
                "id": stix_id,
                "created": created,
                "modified": modified,
                "name": f"Feodo Tracker C2 IP {ip_str}",
                "description": (
                    f"Active {malware_name} command-and-control IPv4 indicator{port_info} "
                    "collected from abuse.ch Feodo Tracker."
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": f"[ipv4-addr:value = '{ip_str}']",
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": created,
            }
        )
    return objects


def normalize_cisa_rss(raw_bytes: bytes, registry: StableUuidV4Registry, limit: int = 10) -> list:
    """CISA RSS XML -> STIX 2.1 identity + report nesneleri."""
    root = ET.fromstring(raw_bytes)
    items = root.findall(".//item")
    if not items:
        return []

    feed_title = clean_text(root.findtext("./channel/title") or "Cybersecurity Threat Advisories", max_len=160)
    publisher_id = registry.get_or_create("cisa_rss", f"publisher:{feed_title}", "identity")
    publisher_obj = {
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": publisher_id,
        "created": "2024-01-01T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
        "name": feed_title,
        "description": f"RSS threat advisory feed publisher: {feed_title}.",
        "identity_class": "organization",
    }

    objects = [publisher_obj]
    report_budget = max(0, limit - 1)
    seen_keys = set()
    for item in items:
        if len(objects) - 1 >= report_budget:
            break
        title = clean_text(item.findtext("title") or "", max_len=240)
        link = (item.findtext("link") or "").strip()
        guid = (item.findtext("guid") or link or title).strip()
        pub_date = format_stix_timestamp(item.findtext("pubDate"), fallback="2024-01-01T00:00:00.000Z")
        desc = clean_text(item.findtext("description") or title, max_len=1500)

        if not title or not guid or guid in seen_keys:
            continue
        seen_keys.add(guid)

        report_id = registry.get_or_create("cisa_rss", guid, "report")
        ext_ref = {
            "source_name": "CISA Advisories",
            "description": f"Advisory link: {link}" if link.startswith(("http://", "https://")) else title,
        }

        objects.append(
            {
                "type": "report",
                "spec_version": STIX_SPEC_VERSION,
                "id": report_id,
                "created": pub_date,
                "modified": pub_date,
                "name": title,
                "description": desc or title,
                "report_types": ["threat-report"],
                "published": pub_date,
                "object_refs": [publisher_id],
                "external_references": [ext_ref],
            }
        )
    return objects


def normalize_cisa_kev_json(raw_bytes: bytes, registry: StableUuidV4Registry, limit: int = 10) -> list:
    """CISA KEV JSON API -> STIX 2.1 vulnerability nesneleri."""
    payload = strict_json_loads(raw_bytes)
    vulns = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
    if not isinstance(vulns, list):
        raise ValueError("CISA KEV vulnerabilities listesi bulunamadi.")

    sorted_vulns = sorted(
        (v for v in vulns if isinstance(v, dict) and v.get("cveID")),
        key=lambda x: (str(x.get("dateAdded", "")), str(x.get("cveID", ""))),
        reverse=True,
    )

    objects = []
    seen_cves = set()
    for entry in sorted_vulns:
        if len(objects) >= limit:
            break
        cve_id = str(entry.get("cveID", "")).strip().upper()
        if not CVE_RE.fullmatch(cve_id) or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)

        date_added = format_stix_timestamp(entry.get("dateAdded"), fallback="2024-01-01T00:00:00.000Z")
        vendor = clean_text(str(entry.get("vendorProject", "")), 120)
        product = clean_text(str(entry.get("product", "")), 120)
        vuln_name = clean_text(str(entry.get("vulnerabilityName", cve_id)), 240)
        short_desc = clean_text(str(entry.get("shortDescription", "")), 1000)
        action = clean_text(str(entry.get("requiredAction", "")), 400)
        full_desc = f"{vuln_name} ({vendor} {product}). {short_desc}"
        if action:
            full_desc = f"{full_desc} Required action: {action}"

        vuln_id = registry.get_or_create("cisa_kev_api", cve_id, "vulnerability")
        objects.append(
            {
                "type": "vulnerability",
                "spec_version": STIX_SPEC_VERSION,
                "id": vuln_id,
                "created": date_added,
                "modified": date_added,
                "name": cve_id,
                "description": full_desc[:1800],
                "external_references": [
                    {"source_name": "cve", "external_id": cve_id},
                    {
                        "source_name": "CISA KEV",
                        "description": "CISA Known Exploited Vulnerabilities Catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
                    },
                ],
            }
        )
    return objects


def normalize_mitre_taxii(raw_bytes: bytes, limit: int = 10) -> list:
    """MITRE ATT&CK TAXII 2.1 zarfini ayristirir (dogrudan yerel STIX 2.1 nesneleri)."""
    env = strict_json_loads(raw_bytes)
    if not isinstance(env, dict):
        raise ValueError("Gecersiz TAXII zarfi.")
    objs = env.get("objects", [])
    if not isinstance(objs, list) or not all(isinstance(o, dict) for o in objs):
        raise ValueError("TAXII objects dizisi gecersiz.")
    return objs[:limit]