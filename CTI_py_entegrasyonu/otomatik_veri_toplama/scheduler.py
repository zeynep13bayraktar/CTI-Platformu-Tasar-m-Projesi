"""Periyodik otomatik veri toplama zamanlayicisi (CLI + Windows Gorev Zamanlayici uyumlu)."""
import argparse
import json
import logging
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .adapters import get_adapter
from .config import (
    DEFAULT_ITEM_LIMIT,
    LOCK_FILE_PATH,
    RATE_DB_PATH,
    SOURCES,
    SOURCES_BY_CODE,
    STATE_DB_PATH,
    SourceConfig,
)
from .http_client import HostRateGate, HttpFetchError, RateLimitStop, SafeHttpClient, exclusive_lock
from .monitor import build_pipeline_summary, build_source_metadata, format_status_table
from .normalizer import StableUuidV4Registry
from .pipeline import LocalStagingPipeline

LOG = logging.getLogger("cti.auto_collector")


def is_source_due(pipeline: LocalStagingPipeline, source: SourceConfig, now_dt: datetime, force: bool = False) -> bool:
    if not source.enabled:
        return False
    if force:
        return True
    last_ts = pipeline.last_run_started_at(source.id)
    if not last_ts:
        return True
    last_dt = datetime.fromisoformat(last_ts)
    if last_dt.tzinfo is None:
        last_dt = last_dt.replace(tzinfo=timezone.utc)
    return now_dt >= last_dt + timedelta(minutes=source.fetch_interval_minutes)


def run_cycle(
    pipeline: LocalStagingPipeline,
    client: SafeHttpClient,
    registry: StableUuidV4Registry,
    sources=SOURCES,
    limit: int = DEFAULT_ITEM_LIMIT,
    force: bool = False,
    now_dt=None,
) -> list:
    now_dt = now_dt or datetime.now(timezone.utc)
    results = []
    for source in sources:
        if not is_source_due(pipeline, source, now_dt, force=force):
            results.append({"source": source.code, "status": "skipped_interval"})
            continue

        adapter = get_adapter(source)
        LOG.info("Kaynak cekiliyor: %s (%s)", source.code, source.source_type)
        try:
            batch = adapter.collect(client=client, registry=registry, limit=limit)
            if not batch.pages:
                pipeline.record_failed_run(source, "Kaynaktan islenebilir kayit donmedi.")
                results.append({"source": source.code, "status": "empty"})
                continue
            outcome = pipeline.ingest_pages(source=source, pages=batch.pages, original_url=batch.request_url)
            results.append(
                {
                    "source": source.code,
                    "status": "ok",
                    "http_status": batch.http_status,
                    "attempts": batch.attempts,
                    "object_count": len(batch.objects),
                    "pages": outcome["pages"],
                    "validation": outcome["validation"],
                    "import": outcome["import"],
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


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="CTI Otomatik Veri Toplama Zamanlayicisi")
    parser.add_argument("--once", action="store_true", help="Tum uygun kaynaklari bir kez calistirir")
    parser.add_argument("--loop", action="store_true", help="Surekli zamanlayici dongusunde calisir")
    parser.add_argument("--tick-seconds", type=int, default=60, help="--loop modunda kontrol araligi (sn)")
    parser.add_argument("--force", action="store_true", help="Kaynak araligini beklemeden hemen ceker")
    parser.add_argument("--source", type=str, default="", help="Virgulle ayrilmis kaynak kodlari (or. feodo_osint,cisa_rss)")
    parser.add_argument("--limit", type=int, default=DEFAULT_ITEM_LIMIT, help="Kaynak basina cekilecek maksimum nesne sayisi")
    parser.add_argument("--status", action="store_true", help="Kaynak izleme tablosunu gosterir")
    parser.add_argument("--status-json", action="store_true", help="Sozlesme dogrulamali JSON durum ciktisi verir")
    parser.add_argument("--print-windows-task", action="store_true", help="Windows Gorev Zamanlayici kayit komutunu yazdirir")
    parser.add_argument("--db-path", type=Path, default=STATE_DB_PATH, help="Yerel SQLite durum dosyasi yolu")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args(argv)

    if args.print_windows_task:
        print_windows_task_snippet()
        return 0

    pipeline = LocalStagingPipeline(db_path=args.db_path)
    try:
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

        if args.source:
            selected = []
            for code in [c.strip() for c in args.source.split(",") if c.strip()]:
                if code not in SOURCES_BY_CODE:
                    raise SystemExit(f"Bilinmeyen kaynak kodu: {code}. Gecerli kodlar: {list(SOURCES_BY_CODE)}")
                selected.append(SOURCES_BY_CODE[code])
        else:
            selected = list(SOURCES)

        rate_gate = HostRateGate(RATE_DB_PATH)
        registry = StableUuidV4Registry(args.db_path)
        client = SafeHttpClient(rate_gate=rate_gate)
        try:
            with exclusive_lock(LOCK_FILE_PATH):
                if args.loop:
                    LOG.info("Zamanlayici dongusu basladi (kontrol araligi: %s sn).", args.tick_seconds)
                    while True:
                        summary = run_cycle(pipeline, client, registry, sources=selected, limit=args.limit, force=args.force)
                        print(json.dumps(summary, indent=2, ensure_ascii=False))
                        time.sleep(max(5, args.tick_seconds))
                else:
                    summary = run_cycle(pipeline, client, registry, sources=selected, limit=args.limit, force=args.force)
                    print(json.dumps(summary, indent=2, ensure_ascii=False))
                    print()
                    print(format_status_table(pipeline.db))
        finally:
            registry.close()
            rate_gate.close()
    finally:
        pipeline.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())