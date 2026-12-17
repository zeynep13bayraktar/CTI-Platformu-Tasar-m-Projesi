"""Ham OSINT, RSS, API ve TAXII verilerini kati STIX 2.1 formatina donusturme modulu."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from .config import MAX_PAGE_OBJECTS

STIX_SPEC_VERSION = "2.1"
HTML_TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
CVE_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVE_FIND_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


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
    """Zeynep'in taxii_format.py kurallariyla ayni sikilikta JSON ayristirici."""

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


def format_dt_stix(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def utc_now_stix() -> str:
    return format_dt_stix(datetime.now(timezone.utc))


def parse_stix_timestamp(raw_value):
    """Cesitli tarih bicimlerini STIX 2.1 UTC zaman damgasina cevirir; eksik/gecersizse None doner."""
    if not raw_value:
        return None
    text = str(raw_value).strip()
    if not text:
        return None

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return format_dt_stix(dt)
        except ValueError:
            return None

    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", text):
        try:
            dt = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return format_dt_stix(dt)
        except ValueError:
            return None

    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return format_dt_stix(dt)
    except ValueError:
        pass

    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return format_dt_stix(dt)
    except (ValueError, TypeError):
        return None


def _advance_stix_timestamp(prev_ts: str, min_ts: str) -> str:
    """Yeni surum icin prev_ts ve min_ts degerlerinden kesinlikle ileri bir STIX zamani uretir."""
    now_dt = datetime.now(timezone.utc)
    prev_dt = datetime.fromisoformat(prev_ts.replace("Z", "+00:00"))
    min_dt = datetime.fromisoformat(min_ts.replace("Z", "+00:00"))
    floor_dt = max(prev_dt + timedelta(milliseconds=1), min_dt)
    chosen = max(now_dt, floor_dt)
    # Milisaniye hassasiyetinde prev_ts ile esit kalmamasini garantile
    if format_dt_stix(chosen) <= prev_ts:
        chosen = prev_dt + timedelta(milliseconds=1)
    return format_dt_stix(chosen)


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


def extract_cves(*texts) -> list:
    found = set()
    for text in texts:
        if not text:
            continue
        for match in CVE_FIND_RE.findall(str(text)):
            found.add(match.upper())
    return sorted(found)


class StableUuidV4Registry:
    """
    Yerel olarak uretilen STIX nesneleri icin kalici kimlik ve surum rehberi.
    - Her (source_code, external_key, stix_type) icin gercek UUIDv4 uretir.
    - Ilk normalizasyon anini (first_normalized_at) ve sabit created zamanini saklar
      (eksik tarihlerde sabit 2024 uydurulmaz).
    - Degismeyen icerikte sabit modified, degisen icerikte ilerleyen modified uretir.
    NOT: Bu tablo (pipeline_state.sqlite3) sifirlanirsa yerel UUIDv4 kimlikleri yeniden uretilir.
    """

    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path), timeout=10)
        self.db.execute("PRAGMA synchronous=FULL")
        self._init_schema()

    def _init_schema(self):
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS stix_id_registry ("
                "source_code TEXT NOT NULL, "
                "external_key TEXT NOT NULL, "
                "stix_type TEXT NOT NULL, "
                "stix_id TEXT NOT NULL UNIQUE, "
                "first_normalized_at TEXT, "
                "created_at TEXT, "
                "last_modified_at TEXT, "
                "last_content_hash TEXT, "
                "PRIMARY KEY (source_code, external_key, stix_type))"
            )
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(stix_id_registry)").fetchall()}
            for col in ("first_normalized_at", "created_at", "last_modified_at", "last_content_hash"):
                if col not in cols:
                    self.db.execute(f"ALTER TABLE stix_id_registry ADD COLUMN {col} TEXT")
            # Eski cisa_rss kayitlarini kimlik kaybi olmadan sans_isc_rss koduna tasi
            self._migrate_source_code("cisa_rss", "sans_isc_rss")

    def _migrate_source_code(self, old_code: str, new_code: str):
        old_rows = self.db.execute(
            "SELECT external_key, stix_type FROM stix_id_registry WHERE source_code = ?",
            (old_code,),
        ).fetchall()
        for ext_key, stix_type in old_rows:
            exists = self.db.execute(
                "SELECT 1 FROM stix_id_registry WHERE source_code = ? AND external_key = ? AND stix_type = ?",
                (new_code, ext_key, stix_type),
            ).fetchone()
            if not exists:
                self.db.execute(
                    "UPDATE stix_id_registry SET source_code = ? "
                    "WHERE source_code = ? AND external_key = ? AND stix_type = ?",
                    (new_code, old_code, ext_key, stix_type),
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
        now_stix = utc_now_stix()
        new_id = f"{stix_type}--{uuid.uuid4()}"
        with self.db:
            self.db.execute(
                "INSERT INTO stix_id_registry "
                "(source_code, external_key, stix_type, stix_id, first_normalized_at, created_at, last_modified_at, last_content_hash) "
                "VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL)",
                (source_code, external_key, stix_type, new_id, now_stix),
            )
        return new_id

    def preview_changed(self, source_code: str, external_key: str, stix_type: str, content_hash: str) -> bool:
        """Kaydin yeni veya iceriginin degismis olup olmadigini yazma yapmadan kontrol eder."""
        row = self.db.execute(
            "SELECT last_content_hash FROM stix_id_registry "
            "WHERE source_code = ? AND external_key = ? AND stix_type = ?",
            (source_code, external_key, stix_type),
        ).fetchone()
        if not row or not row[0]:
            return True
        return row[0] != content_hash

    def resolve_versioned_meta(
        self,
        source_code: str,
        external_key: str,
        stix_type: str,
        content_hash: str,
        source_created=None,
        source_modified=None,
    ) -> tuple:
        """
        (stix_id, created, modified, changed) doner:
        - Sabit id ve sabit created korunur.
        - Icerik hash'i degismediyse modified ayni kalir (changed=False).
        - Icerik degistiyse modified kesinlikle ilerler (changed=True).
        """
        now_stix = utc_now_stix()
        row = self.db.execute(
            "SELECT stix_id, first_normalized_at, created_at, last_modified_at, last_content_hash "
            "FROM stix_id_registry WHERE source_code = ? AND external_key = ? AND stix_type = ?",
            (source_code, external_key, stix_type),
        ).fetchone()

        if row is None:
            stix_id = f"{stix_type}--{uuid.uuid4()}"
            first_norm = now_stix
            created = source_created or first_norm
            modified = source_modified if (source_modified and source_modified >= created) else created
            with self.db:
                self.db.execute(
                    "INSERT INTO stix_id_registry "
                    "(source_code, external_key, stix_type, stix_id, first_normalized_at, created_at, last_modified_at, last_content_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (source_code, external_key, stix_type, stix_id, first_norm, created, modified, content_hash),
                )
            return stix_id, created, modified, True

        stix_id, first_norm, prev_created, prev_modified, prev_hash = row
        first_norm = first_norm or now_stix
        created = prev_created or source_created or first_norm

        if prev_hash == content_hash and prev_modified:
            return stix_id, created, prev_modified, False

        if not prev_modified:
            modified = source_modified if (source_modified and source_modified >= created) else created
        else:
            candidate = source_modified if (source_modified and source_modified > prev_modified) else None
            modified = candidate if candidate else _advance_stix_timestamp(prev_modified, created)

        with self.db:
            self.db.execute(
                "UPDATE stix_id_registry "
                "SET first_normalized_at = ?, created_at = ?, last_modified_at = ?, last_content_hash = ? "
                "WHERE source_code = ? AND external_key = ? AND stix_type = ?",
                (first_norm, created, modified, content_hash, source_code, external_key, stix_type),
            )
        return stix_id, created, modified, True


def _build_publisher_identity(
    registry: StableUuidV4Registry,
    source_code: str,
    publisher_key: str,
    name: str,
    description: str,
) -> dict:
    basis = {"name": name, "description": description, "identity_class": "organization"}
    chash = sha256_hex(canonical_json_bytes(basis))
    stix_id, created, modified, _ = registry.resolve_versioned_meta(
        source_code=source_code,
        external_key=publisher_key,
        stix_type="identity",
        content_hash=chash,
    )
    return {
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": stix_id,
        "created": created,
        "modified": modified,
        "name": name,
        "description": description,
        "identity_class": "organization",
    }


def _select_prioritized(candidates: list, limit: int) -> tuple:
    """
    Degisim/yeni kayit kontrolunu limitten ONCE uygular:
    Once yeni/degismis kayitlari alir, yer kalirsa mevcut kayitlarla tamamlar.
    """
    if limit < 1:
        raise ValueError("limit pozitif bir tamsayi olmalidir (>= 1).")
    changed_items = [c for c in candidates if c["changed"]]
    unchanged_items = [c for c in candidates if not c["changed"]]
    ordered = changed_items + unchanged_items
    selected = ordered[:limit]
    return selected, len(candidates), len(changed_items)


def build_pipeline_pages(objects: list, page_size: int = MAX_PAGE_OBJECTS) -> list:
    """
    Nesne listesini Collector hattinin bekledigi 1..100 nesnelik zarflara boler.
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


def normalize_feodo_csv(
    raw_bytes: bytes,
    registry: StableUuidV4Registry,
    limit: int = 10,
    return_stats: bool = False,
):
    """
    abuse.ch Feodo Tracker CSV -> STIX 2.1 identity + indicator nesneleri.
    - c2_status alanini korur (offline/belirsiz kayda asla Active demez).
    - Ayni IP'nin farkli port ve malware ailelerini tekil IP kanitinda birlestirir.
    - Eksik tarihlerde sabit 2024 uydurmaz.
    """
    if limit < 1:
        raise ValueError("limit >= 1 olmalidir.")

    text = raw_bytes.decode("utf-8-sig", errors="replace")
    data_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not data_lines:
        return ([], {"total_available": 0, "sampled_count": 0, "skipped_invalid": 0, "changed_available": 0}) if return_stats else []

    raw_rows = []
    first_lower = data_lines[0].lower()
    if "dst_ip" in first_lower or "ip" in first_lower:
        reader = csv.DictReader(io.StringIO("\n".join(data_lines)))
        for row in reader:
            cleaned = {str(k).strip().strip('"').lower(): str(v).strip().strip('"') for k, v in row.items() if k}
            ip_val = cleaned.get("dst_ip") or cleaned.get("ip_address") or cleaned.get("ip")
            raw_rows.append(
                {
                    "ip": ip_val or "",
                    "port": cleaned.get("dst_port", ""),
                    "c2_status": (cleaned.get("c2_status") or "").strip().lower(),
                    "malware": cleaned.get("malware", ""),
                    "first_seen": cleaned.get("first_seen") or cleaned.get("first_seen_utc") or "",
                    "last_online": cleaned.get("last_online") or "",
                }
            )
    else:
        for ln in data_lines:
            parts = [p.strip().strip('"') for p in ln.split(",")]
            if parts:
                raw_rows.append({"ip": parts[0], "port": "", "c2_status": "", "malware": "", "first_seen": "", "last_online": ""})

    # Ayni IP'nin farkli port, malware ve c2_status kanitlarini birlestir
    aggregated = {}
    skipped_invalid = 0
    for rec in raw_rows:
        try:
            ip_str = str(ipaddress.IPv4Address(rec["ip"]))
        except ValueError:
            skipped_invalid += 1
            continue
        bucket = aggregated.setdefault(
            ip_str,
            {"ports": set(), "malwares": set(), "statuses": set(), "first_seen": [], "last_online": []},
        )
        if rec["port"]:
            bucket["ports"].add(rec["port"])
        if rec["malware"]:
            bucket["malwares"].add(rec["malware"])
        status_val = rec["c2_status"] if rec["c2_status"] in ("online", "offline") else "unknown"
        bucket["statuses"].add(status_val)
        fs = parse_stix_timestamp(rec["first_seen"])
        lo = parse_stix_timestamp(rec["last_online"])
        if fs:
            bucket["first_seen"].append(fs)
        if lo:
            bucket["last_online"].append(lo)

    if not aggregated:
        stats = {"total_available": 0, "sampled_count": 0, "skipped_invalid": skipped_invalid, "changed_available": 0}
        return ([], stats) if return_stats else []

    publisher = _build_publisher_identity(
        registry=registry,
        source_code="feodo_osint",
        publisher_key="publisher:abuse_ch_feodo",
        name="abuse.ch Feodo Tracker",
        description="OSINT botnet C2 IP blocklist feed publisher (feodotracker.abuse.ch).",
    )
    publisher_id = publisher["id"]

    candidates = []
    for ip_str, info in aggregated.items():
        ports = sorted(info["ports"])
        malwares = sorted(info["malwares"]) or ["Unspecified Botnet C2"]
        if "online" in info["statuses"]:
            effective_status = "online"
            status_phrase = "Online"
        elif "offline" in info["statuses"]:
            effective_status = "offline"
            status_phrase = "Offline"
        else:
            effective_status = "unknown"
            status_phrase = "Status unknown"

        first_seen_ts = min(info["first_seen"]) if info["first_seen"] else None
        last_online_ts = max(info["last_online"]) if info["last_online"] else None
        port_text = ", ".join(ports) if ports else "unspecified"
        malware_text = ", ".join(malwares)
        time_note = (
            f"Source first_seen={first_seen_ts or 'not_provided'}, last_online={last_online_ts or 'not_provided'}."
        )
        description = (
            f"Feodo Tracker C2 IPv4 indicator ({status_phrase}; c2_status={effective_status}). "
            f"Malware family: {malware_text}. Observed destination ports: {port_text}. {time_note}"
        )

        content_basis = {
            "ip": ip_str,
            "ports": ports,
            "malwares": malwares,
            "effective_status": effective_status,
            "all_statuses": sorted(info["statuses"]),
            "first_seen": first_seen_ts,
            "last_online": last_online_ts,
            "description": description,
            "created_by_ref": publisher_id,
        }
        chash = sha256_hex(canonical_json_bytes(content_basis))
        changed = registry.preview_changed("feodo_osint", ip_str, "indicator", chash)
        candidates.append(
            {
                "ip": ip_str,
                "chash": chash,
                "changed": changed,
                "first_seen_ts": first_seen_ts,
                "last_online_ts": last_online_ts,
                "effective_status": effective_status,
                "description": description,
            }
        )

    selected, total_available, changed_available = _select_prioritized(candidates, limit)
    objects = [publisher]
    for item in selected:
        stix_id, created, modified, _ = registry.resolve_versioned_meta(
            source_code="feodo_osint",
            external_key=item["ip"],
            stix_type="indicator",
            content_hash=item["chash"],
            source_created=item["first_seen_ts"],
            source_modified=item["last_online_ts"],
        )
        objects.append(
            {
                "type": "indicator",
                "spec_version": STIX_SPEC_VERSION,
                "id": stix_id,
                "created_by_ref": publisher_id,
                "created": created,
                "modified": modified,
                "name": f"Feodo Tracker C2 IP {item['ip']} ({item['effective_status']})",
                "description": item["description"],
                "indicator_types": ["malicious-activity"],
                "labels": [f"c2-status-{item['effective_status']}", "feodo-tracker"],
                "pattern": f"[ipv4-addr:value = '{item['ip']}']",
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": item["first_seen_ts"] or created,
            }
        )

    stats = {
        "total_available": total_available,
        "sampled_count": len(selected),
        "skipped_invalid": skipped_invalid,
        "changed_available": changed_available,
    }
    return (objects, stats) if return_stats else objects


def normalize_sans_rss(
    raw_bytes: bytes,
    registry: StableUuidV4Registry,
    limit: int = 10,
    return_stats: bool = False,
):
    """
    SANS ISC RSS XML -> STIX 2.1 identity + report nesneleri.
    - Kaynak/yayimci adi dinamik okunur (varsayilan SANS Internet Storm Center).
    - Metinde gecen CVE'ler external_references icinde source_name='cve' ile baglanir.
    - limit=1 olsa bile 1 report + bagli publisher identity uretilir.
    - Eksik pubDate icin sabit 2024 uydurulmaz.
    """
    if limit < 1:
        raise ValueError("limit >= 1 olmalidir.")

    root = ET.fromstring(raw_bytes)
    items = root.findall(".//item")
    if not items:
        stats = {"total_available": 0, "sampled_count": 0, "skipped_invalid": 0, "changed_available": 0}
        return ([], stats) if return_stats else []

    feed_title = clean_text(root.findtext("./channel/title") or "SANS Internet Storm Center", max_len=160)
    publisher = _build_publisher_identity(
        registry=registry,
        source_code="sans_isc_rss",
        publisher_key=f"publisher:{feed_title}",
        name=feed_title,
        description=f"RSS threat advisory feed publisher: {feed_title}.",
    )
    publisher_id = publisher["id"]

    candidates = []
    seen_keys = set()
    skipped_invalid = 0
    for item in items:
        title = clean_text(item.findtext("title") or "", max_len=240)
        link = (item.findtext("link") or "").strip()
        guid = (item.findtext("guid") or link or title).strip()
        raw_pub = item.findtext("pubDate")
        pub_ts = parse_stix_timestamp(raw_pub)
        raw_desc = item.findtext("description") or ""
        desc_clean = clean_text(raw_desc or title, max_len=1400)

        if not title or not guid or guid in seen_keys:
            skipped_invalid += 1
            continue
        seen_keys.add(guid)

        cves = extract_cves(title, raw_desc)
        date_note = "" if pub_ts else " (Source pubDate was not provided; created/published reflects first normalization time.)"
        full_desc = f"{desc_clean or title}{date_note}"[:1800]

        ext_refs = [
            {
                "source_name": feed_title,
                "description": f"Advisory link: {link}" if link.startswith(("http://", "https://")) else title,
            }
        ]
        for cve_id in cves:
            ext_refs.append({"source_name": "cve", "external_id": cve_id})

        content_basis = {
            "guid": guid,
            "title": title,
            "description": full_desc,
            "pub_ts": pub_ts,
            "external_references": ext_refs,
            "created_by_ref": publisher_id,
        }
        chash = sha256_hex(canonical_json_bytes(content_basis))
        changed = registry.preview_changed("sans_isc_rss", guid, "report", chash)
        candidates.append(
            {
                "guid": guid,
                "title": title,
                "description": full_desc,
                "pub_ts": pub_ts,
                "ext_refs": ext_refs,
                "chash": chash,
                "changed": changed,
            }
        )

    if not candidates:
        stats = {"total_available": 0, "sampled_count": 0, "skipped_invalid": skipped_invalid, "changed_available": 0}
        return ([], stats) if return_stats else []

    selected, total_available, changed_available = _select_prioritized(candidates, limit)
    objects = [publisher]
    for item in selected:
        stix_id, created, modified, _ = registry.resolve_versioned_meta(
            source_code="sans_isc_rss",
            external_key=item["guid"],
            stix_type="report",
            content_hash=item["chash"],
            source_created=item["pub_ts"],
            source_modified=item["pub_ts"],
        )
        objects.append(
            {
                "type": "report",
                "spec_version": STIX_SPEC_VERSION,
                "id": stix_id,
                "created_by_ref": publisher_id,
                "created": created,
                "modified": modified,
                "name": item["title"],
                "description": item["description"],
                "report_types": ["threat-report"],
                "published": item["pub_ts"] or created,
                "object_refs": [publisher_id],
                "external_references": item["ext_refs"],
            }
        )

    stats = {
        "total_available": total_available,
        "sampled_count": len(selected),
        "skipped_invalid": skipped_invalid,
        "changed_available": changed_available,
    }
    return (objects, stats) if return_stats else objects


# Eski import uyumlulugu icin takma ad
normalize_cisa_rss = normalize_sans_rss


def normalize_cisa_kev_json(
    raw_bytes: bytes,
    registry: StableUuidV4Registry,
    limit: int = 10,
    return_stats: bool = False,
):
    """
    CISA KEV JSON API -> STIX 2.1 identity + vulnerability nesneleri.
    - Icerik degisikliginde (or. requiredAction) modified ilerleyerek yeni surum uretir.
    - Eksik dateAdded durumunda sabit 2024 uydurmaz.
    """
    if limit < 1:
        raise ValueError("limit >= 1 olmalidir.")

    payload = strict_json_loads(raw_bytes)
    vulns = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
    if not isinstance(vulns, list):
        raise ValueError("CISA KEV vulnerabilities listesi bulunamadi.")

    sorted_vulns = sorted(
        (v for v in vulns if isinstance(v, dict) and v.get("cveID")),
        key=lambda x: (str(x.get("dateAdded", "")), str(x.get("cveID", ""))),
        reverse=True,
    )

    publisher = _build_publisher_identity(
        registry=registry,
        source_code="cisa_kev_api",
        publisher_key="publisher:cisa_kev",
        name="Cybersecurity and Infrastructure Security Agency (CISA)",
        description="Official publisher of the CISA Known Exploited Vulnerabilities (KEV) Catalog.",
    )
    publisher_id = publisher["id"]

    candidates = []
    seen_cves = set()
    skipped_invalid = 0
    for entry in sorted_vulns:
        cve_id = str(entry.get("cveID", "")).strip().upper()
        if not CVE_EXACT_RE.fullmatch(cve_id) or cve_id in seen_cves:
            skipped_invalid += 1
            continue
        seen_cves.add(cve_id)

        date_added_ts = parse_stix_timestamp(entry.get("dateAdded"))
        due_date = clean_text(str(entry.get("dueDate", "")), 40)
        vendor = clean_text(str(entry.get("vendorProject", "")), 120)
        product = clean_text(str(entry.get("product", "")), 120)
        vuln_name = clean_text(str(entry.get("vulnerabilityName", cve_id)), 240)
        short_desc = clean_text(str(entry.get("shortDescription", "")), 900)
        action = clean_text(str(entry.get("requiredAction", "")), 400)
        ransomware = clean_text(str(entry.get("knownRansomwareCampaignUse", "")), 60)

        parts = [f"{vuln_name} ({vendor} {product}). {short_desc}"]
        if action:
            parts.append(f"Required action: {action}")
        if date_added_ts:
            parts.append(f"KEV dateAdded: {date_added_ts}")
        else:
            parts.append("KEV dateAdded: not_provided")
        if due_date:
            parts.append(f"dueDate: {due_date}")
        if ransomware:
            parts.append(f"knownRansomwareCampaignUse: {ransomware}")
        full_desc = " ".join(parts)[:1800]

        ext_refs = [
            {"source_name": "cve", "external_id": cve_id},
            {
                "source_name": "CISA KEV",
                "description": "CISA Known Exploited Vulnerabilities Catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
            },
        ]
        content_basis = {
            "cve_id": cve_id,
            "description": full_desc,
            "external_references": ext_refs,
            "created_by_ref": publisher_id,
        }
        chash = sha256_hex(canonical_json_bytes(content_basis))
        changed = registry.preview_changed("cisa_kev_api", cve_id, "vulnerability", chash)
        candidates.append(
            {
                "cve_id": cve_id,
                "date_added_ts": date_added_ts,
                "description": full_desc,
                "ext_refs": ext_refs,
                "chash": chash,
                "changed": changed,
            }
        )

    if not candidates:
        stats = {"total_available": 0, "sampled_count": 0, "skipped_invalid": skipped_invalid, "changed_available": 0}
        return ([], stats) if return_stats else []

    selected, total_available, changed_available = _select_prioritized(candidates, limit)
    objects = [publisher]
    for item in selected:
        stix_id, created, modified, _ = registry.resolve_versioned_meta(
            source_code="cisa_kev_api",
            external_key=item["cve_id"],
            stix_type="vulnerability",
            content_hash=item["chash"],
            source_created=item["date_added_ts"],
            source_modified=item["date_added_ts"],
        )
        objects.append(
            {
                "type": "vulnerability",
                "spec_version": STIX_SPEC_VERSION,
                "id": stix_id,
                "created_by_ref": publisher_id,
                "created": created,
                "modified": modified,
                "name": item["cve_id"],
                "description": item["description"],
                "external_references": item["ext_refs"],
            }
        )

    stats = {
        "total_available": total_available,
        "sampled_count": len(selected),
        "skipped_invalid": skipped_invalid,
        "changed_available": changed_available,
    }
    return (objects, stats) if return_stats else objects


def parse_taxii_envelope(raw_bytes: bytes, limit: int = MAX_PAGE_OBJECTS) -> tuple:
    """
    TAXII 2.1 zarfini kati kurallarla ayristirir; (objects, more, next_token) doner.
    more=True ise gecerli next token ve bos olmayan objects zorunludur.
    """
    if limit < 1:
        raise ValueError("limit >= 1 olmalidir.")
    env = strict_json_loads(raw_bytes)
    if not isinstance(env, dict):
        raise ValueError("Gecersiz TAXII zarfi.")
    objs = env.get("objects", [])
    if not isinstance(objs, list) or not all(isinstance(o, dict) for o in objs):
        raise ValueError("TAXII objects dizisi gecersiz.")
    more = env.get("more", False)
    if type(more) is not bool:
        raise ValueError("Gecersiz TAXII more alani.")
    next_token = env.get("next")
    if more:
        if not isinstance(next_token, str) or not (1 <= len(next_token) <= 8192):
            raise ValueError("TAXII more=true ancak gecerli next token yok.")
        if not objs:
            raise ValueError("TAXII more=true ancak bos sayfa dondu.")
    else:
        next_token = None
    return objs[:limit], more, next_token


def normalize_mitre_taxii(raw_bytes: bytes, limit: int = 10) -> list:
    """Geriye donuk uyumluluk icin TAXII nesnelerini liste olarak doner."""
    objs, _, _ = parse_taxii_envelope(raw_bytes, limit=limit)
    return objs