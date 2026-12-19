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

from .adapters import PagePayload, RawFetchEvidence
from .config import MAX_PAGE_OBJECTS, SOURCES, SourceConfig, resolve_source
from .normalizer import canonical_json_bytes, sha256_hex, strict_json_loads, version_key

REQUIRED_VALIDATOR_VERSION = "3.3.2"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_stix_payload(payload: dict):
    """
    Zeynep'in cti15_worker_core.py fonksiyonuyla ayni sikilikta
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

CREATE TABLE IF NOT EXISTS source_sync_state (
    source_id INTEGER PRIMARY KEY REFERENCES data_sources(id),
    last_attempt_at TEXT,
    last_success_check_at TEXT,
    last_change_at TEXT,
    last_outcome TEXT,
    taxii_cursor TEXT,
    taxii_more INTEGER NOT NULL DEFAULT 0 CHECK(taxii_more IN (0, 1)),
    nvd_start_index INTEGER NOT NULL DEFAULT 0,
    nvd_last_mod_end TEXT,
    nvd_window_end TEXT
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

CREATE TABLE IF NOT EXISTS raw_fetch_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES data_sources(id),
    run_id INTEGER REFERENCES collection_runs(id),
    document_id INTEGER REFERENCES raw_documents(id),
    request_url TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    raw_sha256 TEXT NOT NULL,
    raw_size_bytes INTEGER NOT NULL,
    normalized_sha256 TEXT,
    raw_content BLOB,
    requested_cursor TEXT,
    next_cursor TEXT,
    fetched_at TEXT NOT NULL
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
    - Atomik lease kontrolu (id + asama + bos olmayan token + gecerli sure).
    - Ham HTTP kaniti (raw_fetch_evidence) ile normalizasyon zarfinin ayrilmasi.
    - Kaynak bazli last_attempt_at / last_success_check_at / last_change_at ve TAXII cursor takibi.
    - Paylasima izinli ice alinan STIX nesnelerini zarfsiz JSON dizisi olarak disa aktarma.
    """

    def __init__(self, db_path: Path, validator=validate_stix_payload, sources=SOURCES):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.validator = validator
        self.db = sqlite3.connect(str(db_path), timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(STAGING_SCHEMA)
        self._ensure_sync_state_columns()
        self._source_id_map = {}
        self._seed_sources(sources)

    def close(self):
        self.db.close()

    def _ensure_sync_state_columns(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(source_sync_state)").fetchall()}
        if "nvd_start_index" not in cols:
            self.db.execute("ALTER TABLE source_sync_state ADD COLUMN nvd_start_index INTEGER NOT NULL DEFAULT 0")
        if "nvd_last_mod_end" not in cols:
            self.db.execute("ALTER TABLE source_sync_state ADD COLUMN nvd_last_mod_end TEXT")
        if "nvd_window_end" not in cols:
            self.db.execute("ALTER TABLE source_sync_state ADD COLUMN nvd_window_end TEXT")
    def _begin_immediate(self):
        self.db.execute("BEGIN IMMEDIATE")

    def _source_db_id(self, source: SourceConfig) -> int:
        if source.code in self._source_id_map:
            return self._source_id_map[source.code]
        row = self.db.execute("SELECT id FROM data_sources WHERE code = ?", (source.code,)).fetchone()
        if row:
            self._source_id_map[source.code] = int(row["id"])
            return int(row["id"])
        return source.id

    def _seed_sources(self, sources):
        now = utc_now_iso()
        self._begin_immediate()
        try:
            for src in sources:
                existing = self.db.execute("SELECT id FROM data_sources WHERE code = ?", (src.code,)).fetchone()
                if not existing and src.legacy_codes:
                    for legacy in src.legacy_codes:
                        old_row = self.db.execute("SELECT id FROM data_sources WHERE code = ?", (legacy,)).fetchone()
                        if old_row:
                            self.db.execute(
                                "UPDATE data_sources SET code = ?, name = ?, base_url = ?, endpoint_url = ? WHERE id = ?",
                                (src.code, src.name, src.base_url, src.endpoint_url, old_row["id"]),
                            )
                            existing = old_row
                            break
                if existing:
                    db_id = int(existing["id"])
                else:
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
                    row = self.db.execute("SELECT id FROM data_sources WHERE code = ?", (src.code,)).fetchone()
                    db_id = int(row["id"]) if row else src.id
                self._source_id_map[src.code] = db_id
                self.db.execute(
                    "INSERT OR IGNORE INTO source_sync_state (source_id, taxii_more) VALUES (?, 0)",
                    (db_id,),
                )
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def _log_event(self, event_key: str, source_id=None, run_id=None, item_id=None):
        self.db.execute(
            "INSERT INTO service_events (event_key, source_id, run_id, item_id, occurred_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (event_key, source_id, run_id, item_id, utc_now_iso()),
        )

    def _touch_sync_state(
        self,
        source_id: int,
        attempt_at: str = None,
        success_check_at: str = None,
        change_at: str = None,
        outcome: str = None,
    ):
        self.db.execute("INSERT OR IGNORE INTO source_sync_state (source_id, taxii_more) VALUES (?, 0)", (source_id,))
        self.db.execute(
            "UPDATE source_sync_state SET "
            "last_attempt_at = COALESCE(?, last_attempt_at), "
            "last_success_check_at = COALESCE(?, last_success_check_at), "
            "last_change_at = COALESCE(?, last_change_at), "
            "last_outcome = COALESCE(?, last_outcome) "
            "WHERE source_id = ?",
            (attempt_at, success_check_at, change_at, outcome, source_id),
        )

    def record_source_check(
        self,
        source: SourceConfig,
        outcome: str,
        changed: bool = False,
        succeeded: bool = True,
        evidence: RawFetchEvidence = None,
    ):
        src_id = self._source_db_id(source)
        now = utc_now_iso()
        self._begin_immediate()
        try:
            self._touch_sync_state(
                src_id,
                attempt_at=now,
                success_check_at=now if succeeded else None,
                change_at=now if changed else None,
                outcome=outcome,
            )
            if evidence is not None:
                self._insert_raw_evidence(src_id, None, None, evidence, None, now)
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def get_source_sync_state(self, source: SourceConfig) -> dict:
        src_id = self._source_db_id(source)
        row = self.db.execute(
            "SELECT last_attempt_at, last_success_check_at, last_change_at, last_outcome, "
            "taxii_cursor, taxii_more, nvd_start_index, nvd_last_mod_end, nvd_window_end "
            "FROM source_sync_state WHERE source_id = ?",
            (src_id,),
        ).fetchone()
        if not row:
            return {
                "last_attempt_at": None,
                "last_success_check_at": None,
                "last_change_at": None,
                "last_outcome": None,
                "taxii_cursor": None,
                "taxii_more": False,
                "nvd_start_index": 0,
                "nvd_last_mod_end": None,
                "nvd_window_end": None,
            }
        return {
            "last_attempt_at": row["last_attempt_at"],
            "last_success_check_at": row["last_success_check_at"],
            "last_change_at": row["last_change_at"],
            "last_outcome": row["last_outcome"],
            "taxii_cursor": row["taxii_cursor"],
            "taxii_more": bool(row["taxii_more"]),
            "nvd_start_index": int(row["nvd_start_index"] or 0),
            "nvd_last_mod_end": row["nvd_last_mod_end"],
            "nvd_window_end": row["nvd_window_end"],
        }

    def save_nvd_sync_state(
        self,
        source: SourceConfig,
        start_index: int,
        last_mod_end: str = None,
        window_end: str = None,
    ):
        src_id = self._source_db_id(source)
        self._begin_immediate()
        try:
            self.db.execute("INSERT OR IGNORE INTO source_sync_state (source_id, taxii_more) VALUES (?, 0)", (src_id,))
            self.db.execute(
                "UPDATE source_sync_state SET nvd_start_index = ?, "
                "nvd_last_mod_end = COALESCE(?, nvd_last_mod_end), "
                "nvd_window_end = ? WHERE source_id = ?",
                (max(0, int(start_index)), last_mod_end, window_end, src_id),
            )
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def save_taxii_cursor(self, source: SourceConfig, next_cursor, has_more: bool):
        src_id = self._source_db_id(source)
        self._begin_immediate()
        try:
            self.db.execute("INSERT OR IGNORE INTO source_sync_state (source_id, taxii_more) VALUES (?, 0)", (src_id,))
            self.db.execute(
                "UPDATE source_sync_state SET taxii_cursor = ?, taxii_more = ? WHERE source_id = ?",
                (next_cursor if has_more else None, int(bool(has_more)), src_id),
            )
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def _insert_raw_evidence(
        self,
        source_id: int,
        run_id,
        doc_id,
        evidence: RawFetchEvidence,
        normalized_sha256,
        fetched_at: str,
    ):
        raw_blob = evidence.raw_bytes if evidence.raw_bytes else None
        self.db.execute(
            "INSERT INTO raw_fetch_evidence "
            "(source_id, run_id, document_id, request_url, http_status, attempts, "
            "raw_sha256, raw_size_bytes, normalized_sha256, raw_content, requested_cursor, next_cursor, fetched_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                source_id,
                run_id,
                doc_id,
                evidence.request_url,
                int(evidence.http_status),
                int(evidence.attempts),
                evidence.raw_sha256,
                int(evidence.raw_size_bytes),
                normalized_sha256,
                raw_blob,
                evidence.requested_cursor,
                evidence.next_cursor,
                fetched_at,
            ),
        )

    def record_failed_run(self, source: SourceConfig, error_message: str) -> int:
        src_id = self._source_db_id(source)
        now = utc_now_iso()
        self._begin_immediate()
        try:
            cur = self.db.execute(
                "INSERT INTO collection_runs "
                "(source_id, started_at, finished_at, status, fetched_count, processed_count, error_message) "
                "VALUES (?, ?, ?, 'failed', 0, 0, ?)",
                (src_id, now, now, str(error_message)[:500]),
            )
            run_id = cur.lastrowid
            self.db.execute("UPDATE data_sources SET last_status = 'failed' WHERE id = ?", (src_id,))
            self._touch_sync_state(src_id, attempt_at=now, outcome="failed")
            self.db.execute("COMMIT")
            return run_id
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def collect_page(
        self,
        source: SourceConfig,
        raw_text: str,
        expected_sha256: str,
        original_url: str,
        evidence: RawFetchEvidence = None,
    ) -> dict:
        """Collector asamasi: 1..100 nesnelik zarfi SHA-256 ile dogrular ve kuyruga ekler."""
        src_id = self._source_db_id(source)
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
        now = utc_now_iso()

        self._begin_immediate()
        try:
            existing = self.db.execute(
                "SELECT id, run_id, raw_text FROM raw_documents WHERE source_id = ? AND external_key = ?",
                (src_id, ext_key),
            ).fetchone()
            if existing:
                if existing["raw_text"] != raw_text:
                    raise RuntimeError("Ayni hash ile tutarsiz ham dokuman tespit edildi.")
                self._log_event("collect:already_queued", source_id=src_id, run_id=existing["run_id"])
                self._touch_sync_state(src_id, attempt_at=now, success_check_at=now, outcome="no_changes")
                if evidence is not None:
                    self._insert_raw_evidence(src_id, existing["run_id"], existing["id"], evidence, actual_hash, now)
                self.db.execute("COMMIT")
                return {
                    "status": "already_queued",
                    "document_id": existing["id"],
                    "run_id": existing["run_id"],
                    "count": len(objs),
                    "sha256": actual_hash,
                }

            run_cur = self.db.execute(
                "INSERT INTO collection_runs "
                "(source_id, started_at, status, fetched_count, processed_count) "
                "VALUES (?, ?, 'pending', ?, 0)",
                (src_id, now, len(objs)),
            )
            run_id = run_cur.lastrowid

            doc_cur = self.db.execute(
                "INSERT INTO raw_documents "
                "(source_id, run_id, external_key, original_url, raw_text, content_hash, published_at, fetched_at) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (src_id, run_id, ext_key, original_url, raw_text, actual_hash, now),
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
            self._log_event("collect:queued", source_id=src_id, run_id=run_id)
            self.db.execute("UPDATE data_sources SET last_status = 'pending' WHERE id = ?", (src_id,))
            self._touch_sync_state(src_id, attempt_at=now, success_check_at=now, change_at=now, outcome="running")
            if evidence is not None:
                self._insert_raw_evidence(src_id, run_id, doc_id, evidence, actual_hash, now)
            self.db.execute("COMMIT")
            return {
                "status": "queued",
                "document_id": doc_id,
                "run_id": run_id,
                "count": len(objs),
                "sha256": actual_hash,
            }
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def claim_validation(self, limit: int = 1, lease_seconds: int = 300, source_id: int = None, run_id: int = None) -> list:
        if limit < 1 or lease_seconds < 1:
            raise ValueError("limit ve lease_seconds >= 1 olmalidir.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = (now_dt + timedelta(seconds=lease_seconds)).isoformat()

        clauses = ["i.status = 'queued'", "(i.lease_token IS NULL OR i.lease_expires_at <= ?)"]
        params = [now]
        if source_id is not None:
            clauses.append("d.source_id = ?")
            params.append(source_id)
        if run_id is not None:
            clauses.append("d.run_id = ?")
            params.append(run_id)
        params.append(limit)

        claimed = []
        self._begin_immediate()
        try:
            rows = self.db.execute(
                "SELECT i.id, i.document_id, i.candidate_payload, i.lease_token, d.source_id, d.run_id "
                "FROM stix_ingestion_items i "
                "JOIN raw_documents d ON d.id = i.document_id "
                f"WHERE {' AND '.join(clauses)} "
                "ORDER BY i.id ASC LIMIT ?",
                params,
            ).fetchall()
            for row in rows:
                token = str(uuid.uuid4())
                was_reclaimed = row["lease_token"] is not None
                cur = self.db.execute(
                    "UPDATE stix_ingestion_items "
                    "SET lease_token = ?, lease_expires_at = ?, attempts = attempts + 1 "
                    "WHERE id = ? AND status = 'queued' AND (lease_token IS NULL OR lease_expires_at <= ?)",
                    (token, exp, row["id"], now),
                )
                if cur.rowcount != 1:
                    continue
                self.db.execute(
                    "UPDATE collection_runs SET status = 'running' WHERE id = ? AND status = 'pending'",
                    (row["run_id"],),
                )
                self._log_event(
                    "validate:reclaimed" if was_reclaimed else "validate:claimed",
                    source_id=row["source_id"],
                    run_id=row["run_id"],
                    item_id=row["id"],
                )
                claimed.append(
                    {
                        "item_id": row["id"],
                        "run_id": row["run_id"],
                        "source_id": row["source_id"],
                        "token": token,
                        "payload": json.loads(row["candidate_payload"]),
                    }
                )
            self.db.execute("COMMIT")
            return claimed
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def finish_validation(self, item_id: int, token: str, ok: bool, issues: list) -> dict:
        """Atomik lease dogrulamasi: id + asama ('queued') + bos olmayan token + gecerli sure."""
        if not isinstance(token, str) or not token.strip():
            raise RuntimeError("Gecersiz veya bos dogrulama lease token.")

        new_status = "validated" if (ok and not issues) else "rejected"
        now = utc_now_iso()

        self._begin_immediate()
        try:
            row = self.db.execute(
                "SELECT i.id, d.source_id, d.run_id "
                "FROM stix_ingestion_items i "
                "JOIN raw_documents d ON d.id = i.document_id "
                "WHERE i.id = ?",
                (item_id,),
            ).fetchone()
            if not row:
                raise RuntimeError("Dogrulama kaydi bulunamadi.")

            cur = self.db.execute(
                "UPDATE stix_ingestion_items "
                "SET status = ?, validation_issues = ?, lease_token = NULL, lease_expires_at = NULL, "
                "validated_at = ?, processed_at = CASE WHEN ? = 'rejected' THEN ? ELSE processed_at END "
                "WHERE id = ? AND status = 'queued' "
                "AND lease_token IS NOT NULL AND lease_token != '' AND lease_token = ? "
                "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?",
                (
                    new_status,
                    json.dumps(issues, ensure_ascii=False),
                    now,
                    new_status,
                    now,
                    item_id,
                    token,
                    now,
                ),
            )
            if cur.rowcount != 1:
                raise RuntimeError("Gecersiz, yanlis asamadaki veya suresi dolmus dogrulama lease token.")

            self._log_event(
                f"validate:{new_status}",
                source_id=row["source_id"],
                run_id=row["run_id"],
                item_id=item_id,
            )
            if new_status == "rejected":
                self._refresh_run_progress(row["run_id"], row["source_id"])
            self.db.execute("COMMIT")
            return {"status": new_status, "item_id": item_id, "run_id": row["run_id"]}
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def claim_import(self, limit: int = 1, lease_seconds: int = 300, source_id: int = None, run_id: int = None) -> list:
        if limit < 1 or lease_seconds < 1:
            raise ValueError("limit ve lease_seconds >= 1 olmalidir.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = (now_dt + timedelta(seconds=lease_seconds)).isoformat()

        clauses = ["i.status = 'validated'", "(i.lease_token IS NULL OR i.lease_expires_at <= ?)"]
        params = [now]
        if source_id is not None:
            clauses.append("d.source_id = ?")
            params.append(source_id)
        if run_id is not None:
            clauses.append("d.run_id = ?")
            params.append(run_id)
        params.append(limit)

        claimed = []
        self._begin_immediate()
        try:
            rows = self.db.execute(
                "SELECT i.id, i.document_id, i.lease_token, d.source_id, d.run_id "
                "FROM stix_ingestion_items i "
                "JOIN raw_documents d ON d.id = i.document_id "
                f"WHERE {' AND '.join(clauses)} "
                "ORDER BY i.id ASC LIMIT ?",
                params,
            ).fetchall()
            for row in rows:
                token = str(uuid.uuid4())
                was_reclaimed = row["lease_token"] is not None
                cur = self.db.execute(
                    "UPDATE stix_ingestion_items "
                    "SET lease_token = ?, lease_expires_at = ? "
                    "WHERE id = ? AND status = 'validated' AND (lease_token IS NULL OR lease_expires_at <= ?)",
                    (token, exp, row["id"], now),
                )
                if cur.rowcount != 1:
                    continue
                self._log_event(
                    "import:reclaimed" if was_reclaimed else "import:claimed",
                    source_id=row["source_id"],
                    run_id=row["run_id"],
                    item_id=row["id"],
                )
                claimed.append(
                    {
                        "item_id": row["id"],
                        "run_id": row["run_id"],
                        "source_id": row["source_id"],
                        "token": token,
                    }
                )
            self.db.execute("COMMIT")
            return claimed
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def finish_import(self, item_id: int, token: str) -> dict:
        """Atomik lease dogrulamasi: id + asama ('validated') + bos olmayan token + gecerli sure."""
        if not isinstance(token, str) or not token.strip():
            raise RuntimeError("Gecersiz veya bos aktarim lease token.")

        now = utc_now_iso()
        self._begin_immediate()
        try:
            row = self.db.execute(
                "SELECT i.id, i.document_id, i.candidate_payload, i.payload_sha256, "
                "d.source_id, d.run_id "
                "FROM stix_ingestion_items i "
                "JOIN raw_documents d ON d.id = i.document_id "
                "WHERE i.id = ?",
                (item_id,),
            ).fetchone()
            if not row:
                raise RuntimeError("Aktarim kaydi bulunamadi.")

            obj = json.loads(row["candidate_payload"])
            stix_id = obj.get("id")
            obj_type = obj.get("type")
            if not isinstance(stix_id, str) or not isinstance(obj_type, str):
                raise RuntimeError("Dogrulanmis STIX nesnesinde id veya type eksik.")
            vkey = version_key(obj)

            existing = self.db.execute(
                "SELECT id, payload_sha256 FROM imported_objects WHERE stix_id = ? AND version_key = ?",
                (stix_id, vkey),
            ).fetchone()

            if existing is None:
                outcome = "imported"
            elif existing["payload_sha256"] == row["payload_sha256"]:
                outcome = "duplicate"
            else:
                outcome = "conflict"

            # Atomik kosullu guncelleme: basarisizsa hicbir sonuc/olay yazilmaz
            cur = self.db.execute(
                "UPDATE stix_ingestion_items "
                "SET status = ?, lease_token = NULL, lease_expires_at = NULL, processed_at = ? "
                "WHERE id = ? AND status = 'validated' "
                "AND lease_token IS NOT NULL AND lease_token != '' AND lease_token = ? "
                "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?",
                (outcome, now, item_id, token, now),
            )
            if cur.rowcount != 1:
                raise RuntimeError("Gecersiz, yanlis asamadaki veya suresi dolmus aktarim lease token.")

            if outcome == "imported":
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
            elif outcome == "conflict":
                self.db.execute(
                    "INSERT INTO ingestion_conflicts (item_id, stix_id, version_key, status, created_at) "
                    "VALUES (?, ?, ?, 'open', ?)",
                    (item_id, stix_id, vkey, now),
                )

            self._log_event(
                f"import:{outcome}",
                source_id=row["source_id"],
                run_id=row["run_id"],
                item_id=item_id,
            )
            self._refresh_run_progress(row["run_id"], row["source_id"])
            self.db.execute("COMMIT")
            return {"status": outcome, "item_id": item_id, "run_id": row["run_id"], "stix_id": stix_id}
        except Exception:
            self.db.execute("ROLLBACK")
            raise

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
        self.db.execute("UPDATE data_sources SET last_status = ? WHERE id = ?", (status, source_id))
        self._touch_sync_state(source_id, outcome=status)

    def get_run_status(self, run_id: int) -> str:
        row = self.db.execute("SELECT status FROM collection_runs WHERE id = ?", (run_id,)).fetchone()
        return str(row["status"]) if row else "failed"

    def run_validation_worker(self, limit: int = 100, source_id: int = None, run_id: int = None) -> dict:
        counts = Counter()
        per_run = {}
        stop = "item_budget"
        for _ in range(limit):
            batch = self.claim_validation(limit=1, lease_seconds=300, source_id=source_id, run_id=run_id)
            if not batch:
                stop = "no_claimable_work"
                break
            item = batch[0]
            ok, issues = self.validator(item["payload"])
            res = self.finish_validation(item["item_id"], item["token"], ok, issues)
            counts[res["status"]] += 1
            r_cnt = per_run.setdefault(res["run_id"], Counter())
            r_cnt[res["status"]] += 1
        return {
            "status": stop,
            "processed": sum(counts.values()),
            "counts": dict(counts),
            "by_run": {rid: dict(cnt) for rid, cnt in per_run.items()},
        }

    def run_import_worker(self, limit: int = 100, source_id: int = None, run_id: int = None) -> dict:
        counts = Counter()
        per_run = {}
        stop = "item_budget"
        for _ in range(limit):
            batch = self.claim_import(limit=1, lease_seconds=300, source_id=source_id, run_id=run_id)
            if not batch:
                stop = "no_claimable_work"
                break
            item = batch[0]
            res = self.finish_import(item["item_id"], item["token"])
            counts[res["status"]] += 1
            r_cnt = per_run.setdefault(res["run_id"], Counter())
            r_cnt[res["status"]] += 1
        return {
            "status": stop,
            "processed": sum(counts.values()),
            "counts": dict(counts),
            "by_run": {rid: dict(cnt) for rid, cnt in per_run.items()},
        }

    def _summarize_run_statuses(self, run_ids: list, any_new_page: bool, recovered_processed: int) -> str:
        if not run_ids:
            return "no_changes"
        statuses = [self.get_run_status(rid) for rid in run_ids]
        if any(s in ("pending", "running") for s in statuses):
            return "running"
        if all(s == "completed" for s in statuses):
            return "completed" if (any_new_page or recovered_processed > 0) else "no_changes"
        if all(s == "failed" for s in statuses):
            return "failed"
        return "partial"

    def ingest_pages(
        self,
        source: SourceConfig,
        pages: list,
        original_url: str,
        recovery_budget: int = 100,
    ) -> dict:
        """
        Sayfalari Collector -> Validator -> Importer asamasindan gecirir.
        - PagePayload veya geriye donuk (raw_text, digest, count) demeti kabul eder.
        - Yeni sayfa gelmese bile (already_queued) kaynakta bekleyen/suresi dolmus isleri
          sinirli bir turda (recovery_budget) isler ve sonucu dogru run_id'ye baglar.
        """
        src_id = self._source_db_id(source)
        collect_results = []
        val_counts = Counter()
        imp_counts = Counter()
        touched_run_ids = []
        any_new_page = False

        for page in pages:
            if isinstance(page, PagePayload):
                raw_text = page.raw_json_text
                digest = page.normalized_sha256
                count = page.object_count
                evidence = page.evidence
                page_url = evidence.request_url
            else:
                raw_text, digest, count = page
                evidence = None
                page_url = original_url

            col = self.collect_page(source, raw_text, digest, page_url, evidence=evidence)
            collect_results.append(col)
            rid = col["run_id"]
            if rid not in touched_run_ids:
                touched_run_ids.append(rid)
            if col["status"] == "queued":
                any_new_page = True
                val_res = self.run_validation_worker(limit=count, source_id=src_id, run_id=rid)
                val_counts.update(val_res["counts"])
                imp_res = self.run_import_worker(limit=count, source_id=src_id, run_id=rid)
                imp_counts.update(imp_res["counts"])

        # Kesinti sonrasi ayni kaynakta bekleyen veya suresi dolmus yarim kalan isleri sinirli turda erit
        rec_val = self.run_validation_worker(limit=recovery_budget, source_id=src_id)
        rec_imp = self.run_import_worker(limit=recovery_budget, source_id=src_id)
        val_counts.update(rec_val["counts"])
        imp_counts.update(rec_imp["counts"])

        for rid in list(rec_val["by_run"].keys()) + list(rec_imp["by_run"].keys()):
            if rid not in touched_run_ids:
                touched_run_ids.append(rid)

        recovered_processed = rec_val["processed"] + rec_imp["processed"]
        final_status = self._summarize_run_statuses(touched_run_ids, any_new_page, recovered_processed)
        run_statuses = {rid: self.get_run_status(rid) for rid in touched_run_ids}

        return {
            "source_code": source.code,
            "final_status": final_status,
            "run_ids": touched_run_ids,
            "run_statuses": run_statuses,
            "pages": collect_results,
            "validation": dict(val_counts),
            "import": dict(imp_counts),
            "recovered": {
                "validated_stage": rec_val["processed"],
                "imported_stage": rec_imp["processed"],
            },
        }

    def export_stix_objects(self, source_codes=None, only_redistributable: bool = True) -> tuple:
        """
        Basariyla ice alinan (imported_objects) STIX 2.1 nesnelerini zarfsiz saf JSON nesneleri
        dizisi ([dict, ...]) ve ayri ozet sozlugu olarak doner.
        CTI17/report.py dosya okuyucusuyla dogrudan uyumludur.
        """
        clauses = []
        params = []
        if only_redistributable:
            clauses.append("s.redistribution_allowed = 1")
        if source_codes:
            resolved = [resolve_source(c).code for c in source_codes]
            placeholders = ",".join("?" for _ in resolved)
            clauses.append(f"s.code IN ({placeholders})")
            params.extend(resolved)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.execute(
            "SELECT o.id, o.stix_id, o.object_type, o.payload, s.code AS source_code, s.redistribution_allowed "
            "FROM imported_objects o "
            "JOIN data_sources s ON s.id = o.source_id "
            f"{where_sql} "
            "ORDER BY o.id ASC",
            params,
        ).fetchall()

        objects = []
        by_source = Counter()
        by_type = Counter()
        for r in rows:
            obj = json.loads(r["payload"])
            if not isinstance(obj, dict):
                raise RuntimeError(f"Beklenmeyen STIX payload bicimi (id={r['id']}).")
            objects.append(obj)
            by_source[str(r["source_code"])] += 1
            by_type[str(r["object_type"])] += 1

        excluded_rows = self.db.execute(
            "SELECT s.code, COUNT(*) AS cnt "
            "FROM imported_objects o JOIN data_sources s ON s.id = o.source_id "
            "WHERE s.redistribution_allowed = 0 GROUP BY s.code"
        ).fetchall()

        summary = {
            "export_format": "stix2.1_object_array",
            "only_redistributable": bool(only_redistributable),
            "total_exported": len(objects),
            "by_source": dict(by_source),
            "by_type": dict(by_type),
            "excluded_non_redistributable": {str(r["code"]): int(r["cnt"]) for r in excluded_rows},
        }
        return objects, summary

    def last_attempt_at(self, source: SourceConfig):
        src_id = self._source_db_id(source)
        row = self.db.execute(
            "SELECT last_attempt_at FROM source_sync_state WHERE source_id = ?",
            (src_id,),
        ).fetchone()
        if row and row["last_attempt_at"]:
            return row["last_attempt_at"]
        return self.last_run_started_at(src_id)

    def last_run_started_at(self, source_id: int):
        row = self.db.execute(
            "SELECT started_at FROM collection_runs WHERE source_id = ? ORDER BY id DESC LIMIT 1",
            (source_id,),
        ).fetchone()
        return row["started_at"] if row else None


class PostgresRpcBridge:
    """
    Zeynep'in mevcut PostgreSQL Collector-Validator-Importer RPC'lerine baglanan kopru.
    DIKKAT: cti.v2_collect_taxii_page yalnizca etkin MITRE TAXII kaynagi (mitre_taxii) icin
    tasarlanmistir; baska kaynak kodlari bilerek reddedilir.
    """

    def __init__(self, conn, validator=validate_stix_payload):
        self.conn = conn
        self.validator = validator

    def _call(self, query: str, args=()):
        return self.conn.execute(query, args).fetchone()[0]

    def collect_taxii_page(self, raw_text: str, expected_sha256: str, source_code: str = "mitre_taxii") -> dict:
        if source_code != "mitre_taxii":
            raise ValueError(
                f"cti.v2_collect_taxii_page yalnizca 'mitre_taxii' kaynagi icindir; '{source_code}' gonderilemez."
            )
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