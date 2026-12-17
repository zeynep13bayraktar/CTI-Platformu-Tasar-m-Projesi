"""Collector-Validator-Importer pipeline entegrasyonu (Yerel Staging + PostgreSQL RPC Koprusu)."""
import hashlib
import json
import sqlite3
import tempfile
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from importlib.metadata import version as pkg_version
from pathlib import Path

from .config import MAX_PAGE_OBJECTS, SOURCES, SourceConfig
from .normalizer import canonical_json_bytes, sha256_hex, strict_json_loads, version_key

REQUIRED_VALIDATOR_VERSION = "3.3.2"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_stix_payload(payload: dict):
    """
    Zeynep'in cti15_worker_core.py fonksiyonuyla birebir ayni sikilikta
    stix2-validator==3.3.2 dogrulamasi yapar.
    """
    from stix2validator import ValidationOptions, validate_file

    installed = pkg_version("stix2-validator")
    if installed != REQUIRED_VALIDATOR_VERSION:
        raise RuntimeError(
            f"stix2-validator surum uyumsuzlugu: beklenen {REQUIRED_VALIDATOR_VERSION}, kurulu {installed}"
        )
    with tempfile.TemporaryDirectory() as tmp_dir:
        item_path = Path(tmp_dir) / "item.json"
        item_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        result = validate_file(str(item_path), ValidationOptions(version="2.1"))
    issues = []
    for sev, attr in (("error", "errors"), ("warning", "warnings")):
        for entry in (getattr(result, attr, None) or []):
            issues.append({"severity": sev, "message": str(entry)})
    for obj_res in (getattr(result, "object_results", None) or []):
        for err in (getattr(obj_res, "errors", None) or []):
            issues.append({"severity": "error", "message": str(err)})
    if not result.is_valid and not issues:
        issues = [{"severity": "error", "message": "STIX validator nesneyi reddetti"}]
    return bool(result.is_valid), issues


STAGING_SCHEMA = """
CREATE TABLE IF NOT EXISTS data_sources (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    base_url TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    fetch_interval_minutes INTEGER,
    redistribution_allowed INTEGER NOT NULL CHECK(redistribution_allowed IN (0, 1)),
    created_at TEXT NOT NULL,
    last_status TEXT
);

CREATE TABLE IF NOT EXISTS collection_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES data_sources(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('pending', 'running', 'completed', 'partial', 'failed')),
    fetched_count INTEGER NOT NULL DEFAULT 0,
    processed_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS raw_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES data_sources(id),
    run_id INTEGER NOT NULL REFERENCES collection_runs(id),
    external_key TEXT NOT NULL,
    original_url TEXT NOT NULL,
    raw_text TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    published_at TEXT,
    fetched_at TEXT NOT NULL,
    UNIQUE(source_id, external_key)
);

CREATE TABLE IF NOT EXISTS stix_ingestion_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL REFERENCES raw_documents(id),
    item_index INTEGER NOT NULL,
    candidate_payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued', 'validated', 'imported', 'duplicate', 'conflict', 'rejected', 'failed')),
    validation_issues TEXT NOT NULL DEFAULT '[]',
    lease_token TEXT,
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    validated_at TEXT,
    processed_at TEXT,
    UNIQUE(document_id, item_index)
);

CREATE TABLE IF NOT EXISTS imported_objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES data_sources(id),
    stix_id TEXT NOT NULL,
    version_key TEXT NOT NULL,
    object_type TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload TEXT NOT NULL,
    first_document_id INTEGER NOT NULL REFERENCES raw_documents(id),
    imported_at TEXT NOT NULL,
    UNIQUE(stix_id, version_key)
);

CREATE TABLE IF NOT EXISTS ingestion_conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id INTEGER NOT NULL REFERENCES stix_ingestion_items(id),
    stix_id TEXT NOT NULL,
    version_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open', 'reviewing', 'resolved', 'rejected')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key TEXT NOT NULL,
    source_id INTEGER,
    run_id INTEGER,
    item_id INTEGER,
    occurred_at TEXT NOT NULL
);
"""


class LocalStagingPipeline:
    """
    Mevcut Collector-Validator-Importer RPC yasam dongusunun yerel SQLite karsiligi.
    PostgreSQL kurulu olmayan ortamlarda gercek STIX 2.1 dogrulama, tekillestirme
    ve izleme sozlesmelerini uctan uca calistirir.
    """

    def __init__(self, db_path: Path, validator=validate_stix_payload, sources=SOURCES):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.validator = validator
        self.db = sqlite3.connect(str(db_path), timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(STAGING_SCHEMA)
        self._seed_sources(sources)

    def close(self):
        self.db.close()

    def _seed_sources(self, sources):
        now = utc_now_iso()
        with self.db:
            for src in sources:
                self.db.execute(
                    "INSERT OR IGNORE INTO data_sources "
                    "(id, code, name, source_type, base_url, endpoint_url, enabled, "
                    "fetch_interval_minutes, redistribution_allowed, created_at, last_status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                    (
                        src.id,
                        src.code,
                        src.name,
                        src.source_type,
                        src.base_url,
                        src.endpoint_url,
                        int(src.enabled),
                        src.fetch_interval_minutes,
                        int(src.redistribution_allowed),
                        now,
                    ),
                )

    def _log_event(self, event_key: str, source_id=None, run_id=None, item_id=None):
        self.db.execute(
            "INSERT INTO service_events (event_key, source_id, run_id, item_id, occurred_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (event_key, source_id, run_id, item_id, utc_now_iso()),
        )

    def record_failed_run(self, source: SourceConfig, error_message: str) -> int:
        now = utc_now_iso()
        with self.db:
            cur = self.db.execute(
                "INSERT INTO collection_runs "
                "(source_id, started_at, finished_at, status, fetched_count, processed_count, error_message) "
                "VALUES (?, ?, ?, 'failed', 0, 0, ?)",
                (source.id, now, now, str(error_message)[:500]),
            )
            run_id = cur.lastrowid
            self.db.execute(
                "UPDATE data_sources SET last_status = 'failed' WHERE id = ?",
                (source.id,),
            )
        return run_id

    def collect_page(self, source: SourceConfig, raw_text: str, expected_sha256: str, original_url: str) -> dict:
        """Collector asamasi: 1..100 nesnelik zarfi SHA-256 ile dogrular ve kuyruga ekler."""
        raw_bytes = raw_text.encode("utf-8")
        actual_hash = sha256_hex(raw_bytes)
        if actual_hash != expected_sha256:
            raise ValueError("Sayfa SHA-256 ozeti uyusmuyor.")

        env = strict_json_loads(raw_bytes)
        if not isinstance(env, dict) or not isinstance(env.get("objects"), list):
            raise ValueError("Gecersiz zarf: objects dizisi gerekli.")
        objs = env["objects"]
        if not (1 <= len(objs) <= MAX_PAGE_OBJECTS) or not all(isinstance(o, dict) for o in objs):
            raise ValueError(f"Sayfa nesne sayisi 1..{MAX_PAGE_OBJECTS} araliginda olmalidir.")

        ext_key = f"v2.{source.source_type}.page.sha256:{actual_hash}"
        existing = self.db.execute(
            "SELECT id, run_id, raw_text FROM raw_documents WHERE source_id = ? AND external_key = ?",
            (source.id, ext_key),
        ).fetchone()
        if existing:
            if existing["raw_text"] != raw_text:
                raise RuntimeError("Ayni hash ile tutarsiz ham dokuman tespit edildi.")
            with self.db:
                self._log_event("collect:already_queued", source_id=source.id, run_id=existing["run_id"])
            return {
                "status": "already_queued",
                "document_id": existing["id"],
                "run_id": existing["run_id"],
                "count": len(objs),
                "sha256": actual_hash,
            }

        now = utc_now_iso()
        with self.db:
            run_cur = self.db.execute(
                "INSERT INTO collection_runs "
                "(source_id, started_at, status, fetched_count, processed_count) "
                "VALUES (?, ?, 'pending', ?, 0)",
                (source.id, now, len(objs)),
            )
            run_id = run_cur.lastrowid

            doc_cur = self.db.execute(
                "INSERT INTO raw_documents "
                "(source_id, run_id, external_key, original_url, raw_text, content_hash, published_at, fetched_at) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (source.id, run_id, ext_key, original_url, raw_text, actual_hash, now),
            )
            doc_id = doc_cur.lastrowid

            for idx, obj in enumerate(objs):
                canon_bytes = canonical_json_bytes(obj)
                self.db.execute(
                    "INSERT INTO stix_ingestion_items "
                    "(document_id, item_index, candidate_payload, payload_sha256, status, validation_issues, attempts) "
                    "VALUES (?, ?, ?, ?, 'queued', '[]', 0)",
                    (doc_id, idx, canon_bytes.decode("utf-8"), sha256_hex(canon_bytes)),
                )
            self._log_event("collect:queued", source_id=source.id, run_id=run_id)
            self.db.execute(
                "UPDATE data_sources SET last_status = 'pending' WHERE id = ?",
                (source.id,),
            )

        return {
            "status": "queued",
            "document_id": doc_id,
            "run_id": run_id,
            "count": len(objs),
            "sha256": actual_hash,
        }

    def claim_validation(self, limit: int = 1, lease_seconds: int = 300) -> list:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        rows = self.db.execute(
            "SELECT i.id, i.document_id, i.candidate_payload, d.source_id, d.run_id "
            "FROM stix_ingestion_items i "
            "JOIN raw_documents d ON d.id = i.document_id "
            "WHERE i.status = 'queued' AND (i.lease_token IS NULL OR i.lease_expires_at <= ?) "
            "ORDER BY i.id ASC LIMIT ?",
            (now, limit),
        ).fetchall()
        claimed = []
        with self.db:
            for row in rows:
                token = str(uuid.uuid4())
                self.db.execute(
                    "UPDATE stix_ingestion_items "
                    "SET lease_token = ?, lease_expires_at = ?, attempts = attempts + 1 "
                    "WHERE id = ?",
                    (token, exp, row["id"]),
                )
                self.db.execute(
                    "UPDATE collection_runs SET status = 'running' WHERE id = ? AND status = 'pending'",
                    (row["run_id"],),
                )
                self._log_event("validate:claimed", source_id=row["source_id"], run_id=row["run_id"], item_id=row["id"])
                claimed.append(
                    {
                        "item_id": row["id"],
                        "token": token,
                        "payload": json.loads(row["candidate_payload"]),
                    }
                )
        return claimed

    def finish_validation(self, item_id: int, token: str, ok: bool, issues: list) -> dict:
        row = self.db.execute(
            "SELECT i.id, i.document_id, i.lease_token, d.source_id, d.run_id "
            "FROM stix_ingestion_items i "
            "JOIN raw_documents d ON d.id = i.document_id "
            "WHERE i.id = ?",
            (item_id,),
        ).fetchone()
        if not row or row["lease_token"] != token:
            raise RuntimeError("Gecersiz dogrulama lease token.")

        new_status = "validated" if (ok and not issues) else "rejected"
        now = utc_now_iso()
        with self.db:
            self.db.execute(
                "UPDATE stix_ingestion_items "
                "SET status = ?, validation_issues = ?, lease_token = NULL, lease_expires_at = NULL, "
                "validated_at = ?, processed_at = CASE WHEN ? = 'rejected' THEN ? ELSE processed_at END "
                "WHERE id = ?",
                (
                    new_status,
                    json.dumps(issues, ensure_ascii=False),
                    now,
                    new_status,
                    now,
                    item_id,
                ),
            )
            self._log_event(
                f"validate:{new_status}",
                source_id=row["source_id"],
                run_id=row["run_id"],
                item_id=item_id,
            )
            if new_status == "rejected":
                self._refresh_run_progress(row["run_id"], row["source_id"])
        return {"status": new_status, "item_id": item_id}

    def claim_import(self, limit: int = 1, lease_seconds: int = 300) -> list:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        rows = self.db.execute(
            "SELECT i.id, i.document_id, i.candidate_payload, d.source_id, d.run_id "
            "FROM stix_ingestion_items i "
            "JOIN raw_documents d ON d.id = i.document_id "
            "WHERE i.status = 'validated' AND (i.lease_token IS NULL OR i.lease_expires_at <= ?) "
            "ORDER BY i.id ASC LIMIT ?",
            (now, limit),
        ).fetchall()
        claimed = []
        with self.db:
            for row in rows:
                token = str(uuid.uuid4())
                self.db.execute(
                    "UPDATE stix_ingestion_items "
                    "SET lease_token = ?, lease_expires_at = ? WHERE id = ?",
                    (token, exp, row["id"]),
                )
                self._log_event("import:claimed", source_id=row["source_id"], run_id=row["run_id"], item_id=row["id"])
                claimed.append({"item_id": row["id"], "token": token})
        return claimed

    def finish_import(self, item_id: int, token: str) -> dict:
        row = self.db.execute(
            "SELECT i.id, i.document_id, i.candidate_payload, i.payload_sha256, i.lease_token, "
            "d.source_id, d.run_id "
            "FROM stix_ingestion_items i "
            "JOIN raw_documents d ON d.id = i.document_id "
            "WHERE i.id = ?",
            (item_id,),
        ).fetchone()
        if not row or row["lease_token"] != token:
            raise RuntimeError("Gecersiz aktarim lease token.")

        obj = json.loads(row["candidate_payload"])
        stix_id = obj.get("id")
        obj_type = obj.get("type")
        if not isinstance(stix_id, str) or not isinstance(obj_type, str):
            raise RuntimeError("Dogrulanmis STIX nesnesinde id veya type eksik.")
        vkey = version_key(obj)
        now = utc_now_iso()

        existing = self.db.execute(
            "SELECT id, payload_sha256 FROM imported_objects WHERE stix_id = ? AND version_key = ?",
            (stix_id, vkey),
        ).fetchone()

        with self.db:
            if existing is None:
                self.db.execute(
                    "INSERT INTO imported_objects "
                    "(source_id, stix_id, version_key, object_type, payload_sha256, payload, first_document_id, imported_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        row["source_id"],
                        stix_id,
                        vkey,
                        obj_type,
                        row["payload_sha256"],
                        row["candidate_payload"],
                        row["document_id"],
                        now,
                    ),
                )
                outcome = "imported"
            elif existing["payload_sha256"] == row["payload_sha256"]:
                outcome = "duplicate"
            else:
                self.db.execute(
                    "INSERT INTO ingestion_conflicts (item_id, stix_id, version_key, status, created_at) "
                    "VALUES (?, ?, ?, 'open', ?)",
                    (item_id, stix_id, vkey, now),
                )
                outcome = "conflict"

            self.db.execute(
                "UPDATE stix_ingestion_items "
                "SET status = ?, lease_token = NULL, lease_expires_at = NULL, processed_at = ? "
                "WHERE id = ?",
                (outcome, now, item_id),
            )
            self._log_event(
                f"import:{outcome}",
                source_id=row["source_id"],
                run_id=row["run_id"],
                item_id=item_id,
            )
            self._refresh_run_progress(row["run_id"], row["source_id"])

        return {"status": outcome, "item_id": item_id, "stix_id": stix_id}

    def _refresh_run_progress(self, run_id: int, source_id: int):
        rows = self.db.execute(
            "SELECT i.status, COUNT(*) AS cnt "
            "FROM stix_ingestion_items i "
            "JOIN raw_documents d ON d.id = i.document_id "
            "WHERE d.run_id = ? GROUP BY i.status",
            (run_id,),
        ).fetchall()
        counts = {r["status"]: r["cnt"] for r in rows}
        total = sum(counts.values())
        terminal = sum(counts.get(k, 0) for k in ("imported", "duplicate", "conflict", "rejected", "failed"))

        if total > 0 and terminal == total:
            bad = counts.get("rejected", 0) + counts.get("conflict", 0) + counts.get("failed", 0)
            good = counts.get("imported", 0) + counts.get("duplicate", 0)
            if bad == 0:
                status = "completed"
            elif good == 0:
                status = "failed"
            else:
                status = "partial"
            finished_at = utc_now_iso()
        else:
            status = "running"
            finished_at = None

        self.db.execute(
            "UPDATE collection_runs SET processed_count = ?, status = ?, finished_at = ? WHERE id = ?",
            (terminal, status, finished_at, run_id),
        )
        self.db.execute(
            "UPDATE data_sources SET last_status = ? WHERE id = ?",
            (status, source_id),
        )

    def run_validation_worker(self, limit: int = 100) -> dict:
        counts = Counter()
        stop = "item_budget"
        for _ in range(limit):
            batch = self.claim_validation(limit=1, lease_seconds=300)
            if not batch:
                stop = "no_claimable_work"
                break
            item = batch[0]
            ok, issues = self.validator(item["payload"])
            res = self.finish_validation(item["item_id"], item["token"], ok, issues)
            counts[res["status"]] += 1
        return {"status": stop, "processed": sum(counts.values()), "counts": dict(counts)}

    def run_import_worker(self, limit: int = 100) -> dict:
        counts = Counter()
        stop = "item_budget"
        for _ in range(limit):
            batch = self.claim_import(limit=1, lease_seconds=300)
            if not batch:
                stop = "no_claimable_work"
                break
            item = batch[0]
            res = self.finish_import(item["item_id"], item["token"])
            counts[res["status"]] += 1
        return {"status": stop, "processed": sum(counts.values()), "counts": dict(counts)}

    def ingest_pages(self, source: SourceConfig, pages: list, original_url: str) -> dict:
        """Sayfalari sirasiyla Collector -> Validator -> Importer asamasindan gecirir."""
        collect_results = []
        val_counts = Counter()
        imp_counts = Counter()
        for raw_text, digest, count in pages:
            col = self.collect_page(source, raw_text, digest, original_url)
            collect_results.append(col)
            if col["status"] == "queued":
                val_res = self.run_validation_worker(limit=count)
                val_counts.update(val_res["counts"])
                imp_res = self.run_import_worker(limit=count)
                imp_counts.update(imp_res["counts"])
        return {
            "source_code": source.code,
            "pages": collect_results,
            "validation": dict(val_counts),
            "import": dict(imp_counts),
        }

    def last_run_started_at(self, source_id: int):
        row = self.db.execute(
            "SELECT started_at FROM collection_runs WHERE source_id = ? ORDER BY id DESC LIMIT 1",
            (source_id,),
        ).fetchone()
        return row["started_at"] if row else None


class PostgresRpcBridge:
    """
    Zeynep'in mevcut PostgreSQL Collector-Validator-Importer RPC'lerine
    (cti.v2_collect_taxii_page, v2_claim_validation, v2_finish_validation,
    v2_claim_import, v2_finish_import) dogrudan baglanan kopru.
    """

    def __init__(self, conn, validator=validate_stix_payload):
        self.conn = conn
        self.validator = validator

    def _call(self, query: str, args=()):
        return self.conn.execute(query, args).fetchone()[0]

    def collect_taxii_page(self, raw_text: str, expected_sha256: str) -> dict:
        if hashlib.sha256(raw_text.encode("utf-8")).hexdigest() != expected_sha256:
            raise RuntimeError("page_hash_mismatch")
        n = len(json.loads(raw_text)["objects"])
        if not (1 <= n <= MAX_PAGE_OBJECTS):
            raise RuntimeError("page_size")
        res = self._call("SELECT cti.v2_collect_taxii_page(%s)", (raw_text,))
        if res["status"] not in ("queued", "already_queued") or res["sha256"] != expected_sha256 or res["count"] != n:
            raise RuntimeError("collect_result_mismatch")
        return {
            "status": res["status"],
            "document_id": res["document_id"],
            "run_id": res["run_id"],
            "count": n,
        }

    def run_stage(self, stage: str, limit: int = 100) -> dict:
        from psycopg.types.json import Jsonb

        counts = Counter()
        stop = "item_budget"
        for _ in range(limit):
            query = (
                "SELECT cti.v2_claim_validation(%s,%s)"
                if stage == "validate"
                else "SELECT cti.v2_claim_import(%s,%s)"
            )
            batch = self._call(query, (1, 300))
            if not batch:
                stop = "no_claimable_work"
                break
            item = batch[0]
            if stage == "validate":
                ok, issues = self.validator(item["payload"])
                res = self._call(
                    "SELECT cti.v2_finish_validation(%s,%s,%s,%s,%s)",
                    (item["item_id"], item["token"], Jsonb(item["payload"]), ok, Jsonb(issues)),
                )
            else:
                res = self._call("SELECT cti.v2_finish_import(%s,%s)", (item["item_id"], item["token"]))
            counts[res["status"]] += 1
        return {"status": stop, "processed": sum(counts.values()), "counts": dict(counts)}