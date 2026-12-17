"""Kaynak izleme: son kontrol/degisim zamani, islem sonucu ve sozlesme uyumlu raporlama."""
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.pipeline_contract_dev import validate_pipeline
from api.source_metadata_contract_dev import validate_sources


def build_source_metadata(db: sqlite3.Connection) -> dict:
    """api/source_metadata_contract_dev.py sozlesmesiyle birebir uyumlu kaynak izleme ozeti."""
    sources_rows = db.execute(
        "SELECT id, name, source_type, enabled, fetch_interval_minutes, "
        "redistribution_allowed, created_at, last_status "
        "FROM data_sources ORDER BY id ASC LIMIT 100"
    ).fetchall()
    runs_rows = db.execute(
        "SELECT r.id, r.source_id, s.name AS source_name, r.started_at, r.finished_at, "
        "r.status, r.fetched_count, r.processed_count "
        "FROM collection_runs r JOIN data_sources s ON s.id = r.source_id "
        "ORDER BY r.id DESC LIMIT 200"
    ).fetchall()
    docs_rows = db.execute(
        "SELECT d.id, d.source_id, s.name AS source_name, d.run_id, d.published_at, d.fetched_at "
        "FROM raw_documents d JOIN data_sources s ON s.id = d.source_id "
        "ORDER BY d.id DESC LIMIT 200"
    ).fetchall()

    totals = {
        "sources": db.execute("SELECT COUNT(*) FROM data_sources").fetchone()[0],
        "enabled": db.execute("SELECT COUNT(*) FROM data_sources WHERE enabled = 1").fetchone()[0],
        "runs": db.execute("SELECT COUNT(*) FROM collection_runs").fetchone()[0],
        "completed": db.execute("SELECT COUNT(*) FROM collection_runs WHERE status = 'completed'").fetchone()[0],
        "running": db.execute("SELECT COUNT(*) FROM collection_runs WHERE status = 'running'").fetchone()[0],
        "partial_failed": db.execute(
            "SELECT COUNT(*) FROM collection_runs WHERE status IN ('partial', 'failed')"
        ).fetchone()[0],
        "documents": db.execute("SELECT COUNT(*) FROM raw_documents").fetchone()[0],
    }

    payload = {
        "totals": totals,
        "sources": [
            {
                "id": int(r["id"]),
                "name": str(r["name"]),
                "source_type": str(r["source_type"]),
                "enabled": bool(r["enabled"]),
                "fetch_interval_minutes": int(r["fetch_interval_minutes"])
                if r["fetch_interval_minutes"] is not None
                else None,
                "redistribution_allowed": bool(r["redistribution_allowed"]),
                "created_at": str(r["created_at"]),
                "last_status": str(r["last_status"]) if r["last_status"] is not None else None,
            }
            for r in sources_rows
        ],
        "runs": [
            {
                "id": int(r["id"]),
                "source_id": int(r["source_id"]),
                "source_name": str(r["source_name"]),
                "started_at": str(r["started_at"]),
                "finished_at": str(r["finished_at"]) if r["finished_at"] is not None else None,
                "status": str(r["status"]),
                "fetched_count": int(r["fetched_count"]),
                "processed_count": int(r["processed_count"]),
            }
            for r in runs_rows
        ],
        "documents": [
            {
                "id": int(r["id"]),
                "source_id": int(r["source_id"]),
                "source_name": str(r["source_name"]),
                "run_id": int(r["run_id"]) if r["run_id"] is not None else None,
                "published_at": str(r["published_at"]) if r["published_at"] is not None else None,
                "fetched_at": str(r["fetched_at"]),
            }
            for r in docs_rows
        ],
    }
    return validate_sources(payload)


def build_pipeline_summary(db: sqlite3.Connection) -> dict:
    """api/pipeline_contract_dev.py sozlesmesiyle birebir uyumlu pipeline ozeti."""
    now = datetime.now(timezone.utc).isoformat()
    cand_rows = db.execute("SELECT status, COUNT(*) AS cnt FROM stix_ingestion_items GROUP BY status").fetchall()
    conf_rows = db.execute("SELECT status, COUNT(*) AS cnt FROM ingestion_conflicts GROUP BY status").fetchall()
    evt_rows = db.execute("SELECT event_key, COUNT(*) AS cnt FROM service_events GROUP BY event_key").fetchall()

    active_leases = db.execute(
        "SELECT COUNT(*) FROM stix_ingestion_items WHERE lease_token IS NOT NULL AND lease_expires_at > ?",
        (now,),
    ).fetchone()[0]
    expired_leases = db.execute(
        "SELECT COUNT(*) FROM stix_ingestion_items WHERE lease_token IS NOT NULL AND lease_expires_at <= ?",
        (now,),
    ).fetchone()[0]

    payload = {
        "candidate_status": {str(r["status"]): int(r["cnt"]) for r in cand_rows},
        "conflict_status": {str(r["status"]): int(r["cnt"]) for r in conf_rows},
        "service_events": {str(r["event_key"]): int(r["cnt"]) for r in evt_rows},
        "leases": {"active": int(active_leases), "expired": int(expired_leases)},
    }
    return validate_pipeline(payload)


def format_status_table(db: sqlite3.Connection) -> str:
    """Terminalde okunabilir kaynak izleme tablosu uretir."""
    src_meta = build_source_metadata(db)
    pipe_meta = build_pipeline_summary(db)

    sync_by_src = {}
    try:
        for r in db.execute(
            "SELECT source_id, last_attempt_at, last_success_check_at, last_change_at, last_outcome, taxii_more "
            "FROM source_sync_state"
        ).fetchall():
            sync_by_src[int(r["source_id"])] = r
    except sqlite3.OperationalError:
        pass

    imported_by_src = {
        int(r[0]): int(r[1])
        for r in db.execute("SELECT source_id, COUNT(*) FROM imported_objects GROUP BY source_id").fetchall()
    }
    evidence_count = 0
    try:
        evidence_count = db.execute("SELECT COUNT(*) FROM raw_fetch_evidence").fetchone()[0]
    except sqlite3.OperationalError:
        pass

    lines = [
        "=== CTI KAYNAK IZLEME DURUMU ===",
        f"{'ID':<4} {'Tur':<6} {'Sonuc':<12} {'Son Kontrol (UTC)':<21} {'Son Degisim (UTC)':<21} {'Kayit':<6} Kaynak",
        "-" * 115,
    ]
    for src in src_meta["sources"]:
        sync = sync_by_src.get(src["id"])
        last_check = (sync["last_success_check_at"][:19] if (sync and sync["last_success_check_at"]) else "-")
        last_chg = (sync["last_change_at"][:19] if (sync and sync["last_change_at"]) else "-")
        outcome = (sync["last_outcome"] if (sync and sync["last_outcome"]) else (src["last_status"] or "bekliyor"))
        imp_cnt = imported_by_src.get(src["id"], 0)
        lines.append(
            f"{src['id']:<4} {src['source_type']:<6} {outcome:<12} {last_check:<21} {last_chg:<21} {imp_cnt:<6} {src['name']}"
        )

    lines.append("-" * 115)
    lines.append(
        f"Toplam Kaynak: {src_meta['totals']['sources']} | "
        f"Calisma: {src_meta['totals']['runs']} (Tamamlanan: {src_meta['totals']['completed']}, "
        f"Kismi/Hata: {src_meta['totals']['partial_failed']}) | "
        f"Dokuman: {src_meta['totals']['documents']} | Ham Kanit: {evidence_count}"
    )
    lines.append(f"Pipeline Durumu: {pipe_meta['candidate_status']}")
    lines.append(f"Servis Olaylari: {pipe_meta['service_events']}")
    return "\n".join(lines)