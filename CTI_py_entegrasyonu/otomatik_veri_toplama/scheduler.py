"""Periyodik otomatik veri toplama zamanlayicisi (CLI + Windows Gorev Zamanlayici uyumlu)."""
import argparse
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .adapters import RawFetchEvidence, get_adapter
from .config import (
    DEFAULT_ITEM_LIMIT,
    DEFAULT_MAX_PAGES,
    LOCK_FILE_PATH,
    RATE_DB_PATH,
    SOURCES,
    STATE_DB_PATH,
    SourceConfig,
    resolve_source,
)
from .http_client import HostRateGate, HttpFetchError, RateLimitStop, SafeHttpClient, exclusive_lock
from .monitor import build_pipeline_summary, build_source_metadata, format_status_table
from .normalizer import StableUuidV4Registry, sha256_hex
from .pipeline import LocalStagingPipeline

LOG = logging.getLogger("cti.auto_collector")


def is_source_due(pipeline: LocalStagingPipeline, source: SourceConfig, now_dt: datetime, force: bool = False) -> bool:
    if not source.enabled:
        return False
    if force:
        return True
    last_ts = pipeline.last_attempt_at(source)
    if not last_ts:
        return True
    last_dt = datetime.fromisoformat(last_ts)
    if last_dt.tzinfo is None:
        last_dt = last_dt.replace(tzinfo=timezone.utc)
    return now_dt >= last_dt + timedelta(minutes=source.fetch_interval_minutes)


def compute_exit_code(results: list) -> int:
    """Tek seferlik calistirmada failed/partial durumlarinda sifirdan farkli hata kodu doner."""
    statuses = {r.get("status") for r in results}
    if "failed" in statuses:
        return 1
    if "partial" in statuses:
        return 2
    return 0


def run_cycle(
    pipeline: LocalStagingPipeline,
    client: SafeHttpClient,
    registry: StableUuidV4Registry,
    sources=SOURCES,
    limit: int = DEFAULT_ITEM_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
    force: bool = False,
    now_dt=None,
) -> list:
    if limit < 1:
        raise ValueError("limit >= 1 olmalidir.")
    if max_pages < 1:
        raise ValueError("max_pages >= 1 olmalidir.")

    now_dt = now_dt or datetime.now(timezone.utc)
    results = []
    for source in sources:
        if not is_source_due(pipeline, source, now_dt, force=force):
            results.append({"source": source.code, "status": "skipped_interval"})
            continue

        adapter = get_adapter(source)
        sync_state = pipeline.get_source_sync_state(source)
        cursor = sync_state["taxii_cursor"] if source.source_type == "taxii" else None

        LOG.info("Kaynak cekiliyor: %s (%s)", source.code, source.source_type)
        try:
            if source.code == "nvd_api":
                batch = adapter.collect(
                    client=client,
                    registry=registry,
                    limit=limit,
                    cursor=cursor,
                    max_pages=max_pages,
                    start_index=sync_state.get("nvd_start_index", 0),
                    last_mod_start=sync_state.get("nvd_last_mod_end"),
                    window_end=sync_state.get("nvd_window_end"),
                    now_dt=now_dt,
                )
            else:
                batch = adapter.collect(
                    client=client,
                    registry=registry,
                    limit=limit,
                    cursor=cursor,
                    max_pages=max_pages,
                )
            if not batch.pages:
                if batch.empty_valid:
                    ev = RawFetchEvidence(
                        request_url=batch.request_url,
                        http_status=batch.http_status,
                        attempts=batch.attempts,
                        raw_sha256=sha256_hex(batch.raw_bytes),
                        raw_size_bytes=len(batch.raw_bytes),
                        raw_bytes=batch.raw_bytes if source.store_raw_content else b"",
                        requested_cursor=cursor,
                        next_cursor=batch.next_cursor,
                        more=batch.has_more,
                    )
                    src_db_id = pipeline._source_db_id(source)
                    rec_val = pipeline.run_validation_worker(limit=100, source_id=src_db_id)
                    rec_imp = pipeline.run_import_worker(limit=100, source_id=src_db_id)
                    recovered_total = rec_val["processed"] + rec_imp["processed"]
                    pipeline.record_source_check(
                        source,
                        outcome="empty_valid",
                        changed=(recovered_total > 0),
                        succeeded=True,
                        evidence=ev,
                    )
                    if source.source_type == "taxii":
                        pipeline.save_taxii_cursor(source, batch.next_cursor, batch.has_more)
                    if source.code == "nvd_api":
                        pipeline.save_nvd_sync_state(
                            source,
                            batch.next_start_index,
                            batch.last_mod_end,
                            batch.window_end,
                        )
                    results.append(
                        {
                            "source": source.code,
                            "status": "empty_valid",
                            "http_status": batch.http_status,
                            "attempts": batch.attempts,
                            "object_count": 0,
                            "stats": batch.stats,
                            "recovered": {
                                "validated_stage": rec_val["processed"],
                                "imported_stage": rec_imp["processed"],
                            },
                        }
                    )
                    continue

                pipeline.record_failed_run(source, "Kaynaktan islenebilir kayit donmedi.")
                results.append({"source": source.code, "status": "failed", "error": "Kaynaktan islenebilir kayit donmedi."})
                continue

            outcome = pipeline.ingest_pages(source=source, pages=batch.pages, original_url=batch.request_url)
            final_status = outcome["final_status"]

            # TAXII ve NVD ilerleme bilgisi yalnizca tam basarida (completed / no_changes) guncellenir
            if source.source_type == "taxii" and final_status in ("completed", "no_changes"):
                pipeline.save_taxii_cursor(source, batch.next_cursor, batch.has_more)
            if source.code == "nvd_api" and final_status in ("completed", "no_changes"):
                pipeline.save_nvd_sync_state(
                    source,
                    batch.next_start_index,
                    batch.last_mod_end,
                    batch.window_end,
                )

            results.append(
                {
                    "source": source.code,
                    "status": final_status,
                    "http_status": batch.http_status,
                    "attempts": batch.attempts,
                    "object_count": len(batch.objects),
                    "stats": batch.stats,
                    "run_ids": outcome["run_ids"],
                    "run_statuses": outcome["run_statuses"],
                    "pages": outcome["pages"],
                    "validation": outcome["validation"],
                    "import": outcome["import"],
                    "recovered": outcome["recovered"],
                    "has_more": batch.has_more,
                }
            )
        except (RateLimitStop, HttpFetchError, Exception) as exc:
            LOG.error("Kaynak hatasi [%s]: %s", source.code, exc)
            pipeline.record_failed_run(source, str(exc))
            results.append({"source": source.code, "status": "failed", "error": str(exc)})
    return results


def print_windows_task_snippet():
    root = Path(__file__).resolve().parent.parent
    snippet = f"""
# Normal PowerShell'de {root} klasorunde calistirin:
$ErrorActionPreference = 'Stop'
$root = '{root}'
$py = Join-Path $root '.venv\\Scripts\\python.exe'
$task = 'CTI-Otomatik-Veri-Toplama'
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {{ throw 'Gorev zaten kayitli.' }}
$action = New-ScheduledTaskAction -Execute $py -Argument '-m otomatik_veri_toplama.scheduler --once' -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 60)
$principal = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Get-ScheduledTaskInfo -TaskName $task
""".strip()
    print(snippet)


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Pozitif bir tamsayi olmalidir.") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("Deger en az 1 olmalidir.")
    return n


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="CTI Otomatik Veri Toplama Zamanlayicisi")
    parser.add_argument("--once", action="store_true", help="Tum uygun kaynaklari bir kez calistirir")
    parser.add_argument("--loop", action="store_true", help="Surekli zamanlayici dongusunde calisir")
    parser.add_argument("--tick-seconds", type=_positive_int, default=60, help="--loop modunda kontrol araligi (sn)")
    parser.add_argument("--force", action="store_true", help="Kaynak araligini beklemeden hemen ceker")
    parser.add_argument(
        "--source",
        type=str,
        default="",
        help="Virgulle ayrilmis kaynak kodlari (or. feodo_osint,sans_isc_rss,cisa_kev_api,mitre_taxii)",
    )
    parser.add_argument("--limit", type=_positive_int, default=DEFAULT_ITEM_LIMIT, help="Kaynak basina maksimum kayit (>= 1)")
    parser.add_argument("--max-pages", type=_positive_int, default=DEFAULT_MAX_PAGES, help="TAXII icin sayfa butcesi (>= 1)")
    parser.add_argument("--status", action="store_true", help="Kaynak izleme tablosunu gosterir")
    parser.add_argument("--status-json", action="store_true", help="Sozlesme dogrulamali JSON durum ciktisi verir")
    parser.add_argument(
        "--export-stix",
        type=Path,
        default=None,
        help="Ice alinan ve paylasima izinli STIX 2.1 nesnelerini saf JSON dizisi ([...]) olarak disari aktarir",
    )
    parser.add_argument(
        "--export-summary",
        type=Path,
        default=None,
        help="--export-stix ozet sayaclarini ayri bir JSON dosyasina yazar",
    )
    parser.add_argument("--print-windows-task", action="store_true", help="Windows Gorev Zamanlayici kayit komutunu yazdirir")
    parser.add_argument("--db-path", type=Path, default=STATE_DB_PATH, help="Yerel SQLite durum dosyasi yolu")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args(argv)

    if args.print_windows_task:
        print_windows_task_snippet()
        return 0

    selected_codes = None
    if args.source:
        selected = []
        selected_codes = []
        for raw_code in [c.strip() for c in args.source.split(",") if c.strip()]:
            try:
                src = resolve_source(raw_code)
            except ValueError as exc:
                raise SystemExit(str(exc)) from exc
            if src.code not in selected_codes:
                selected.append(src)
                selected_codes.append(src.code)
    else:
        selected = list(SOURCES)

    pipeline = LocalStagingPipeline(db_path=args.db_path)
    try:
        if args.export_stix is not None:
            objects, summary = pipeline.export_stix_objects(source_codes=selected_codes, only_redistributable=True)
            args.export_stix.parent.mkdir(parents=True, exist_ok=True)
            args.export_stix.write_text(json.dumps(objects, indent=2, ensure_ascii=False), encoding="utf-8")
            summary["output_path"] = str(args.export_stix)
            if args.export_summary is not None:
                args.export_summary.parent.mkdir(parents=True, exist_ok=True)
                args.export_summary.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps(summary, indent=2, ensure_ascii=False))
            return 0

        if args.status:
            print(format_status_table(pipeline.db))
            return 0
        if args.status_json:
            payload = {
                "source_metadata": build_source_metadata(pipeline.db),
                "pipeline": build_pipeline_summary(pipeline.db),
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0

        rate_gate = HostRateGate(RATE_DB_PATH)
        registry = StableUuidV4Registry(args.db_path)
        client = SafeHttpClient(rate_gate=rate_gate)
        try:
            with exclusive_lock(LOCK_FILE_PATH):
                if args.loop:
                    LOG.info("Zamanlayici dongusu basladi (kontrol araligi: %s sn).", args.tick_seconds)
                    while True:
                        summary = run_cycle(
                            pipeline,
                            client,
                            registry,
                            sources=selected,
                            limit=args.limit,
                            max_pages=args.max_pages,
                            force=args.force,
                        )
                        print(json.dumps(summary, indent=2, ensure_ascii=False))
                        time.sleep(max(5, args.tick_seconds))
                else:
                    summary = run_cycle(
                        pipeline,
                        client,
                        registry,
                        sources=selected,
                        limit=args.limit,
                        max_pages=args.max_pages,
                        force=args.force,
                    )
                    print(json.dumps(summary, indent=2, ensure_ascii=False))
                    print()
                    print(format_status_table(pipeline.db))
                    return compute_exit_code(summary)
        finally:
            registry.close()
            rate_gate.close()
    finally:
        pipeline.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())