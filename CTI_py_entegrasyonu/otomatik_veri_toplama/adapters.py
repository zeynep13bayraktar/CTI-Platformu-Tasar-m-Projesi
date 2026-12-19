from datetime import datetime, timedelta, timezone
import json
"""Secilen OSINT, RSS, API ve TAXII kaynaklari icin veri toplama adaptorleri."""
from dataclasses import dataclass, field
from urllib.parse import urlencode

from .config import DEFAULT_ITEM_LIMIT, DEFAULT_MAX_PAGES, SourceConfig
from .http_client import SafeHttpClient
from .normalizer import (
    StableUuidV4Registry,
    build_pipeline_pages,
    normalize_cisa_kev_json,
    normalize_feodo_csv,
    normalize_nvd_json,
    normalize_sans_rss,
    parse_taxii_envelope,
    sha256_hex,
)


@dataclass(frozen=True)
class RawFetchEvidence:
    request_url: str
    http_status: int
    attempts: int
    raw_sha256: str
    raw_size_bytes: int
    raw_bytes: bytes  # sadece store_raw_content=True ise diske yazilir
    requested_cursor: str = None
    next_cursor: str = None
    more: bool = False


@dataclass(frozen=True)
class PagePayload:
    raw_json_text: str
    normalized_sha256: str
    object_count: int
    evidence: RawFetchEvidence


@dataclass(frozen=True)
class CollectionBatch:
    source: SourceConfig
    request_url: str
    raw_bytes: bytes
    http_status: int
    attempts: int
    objects: list
    pages: list  # [PagePayload, ...]
    next_cursor: str = None
    has_more: bool = False
    empty_valid: bool = False
    next_start_index: int = 0
    last_mod_end: str = None
    window_end: str = None
    stats: dict = field(default_factory=dict)


class BaseAdapter:
    def __init__(self, source: SourceConfig):
        self.source = source

    def collect(
        self,
        client: SafeHttpClient,
        registry: StableUuidV4Registry,
        limit: int = DEFAULT_ITEM_LIMIT,
        cursor: str = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> CollectionBatch:
        raise NotImplementedError


class MitreTaxiiAdapter(BaseAdapter):
    """Artımli TAXII 2.1 toplayicisi: more/next takibi, dongu korumasi ve sayfa butcesi."""

    def collect(
        self,
        client: SafeHttpClient,
        registry: StableUuidV4Registry,
        limit: int = DEFAULT_ITEM_LIMIT,
        cursor: str = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> CollectionBatch:
        if limit < 1:
            raise ValueError("limit >= 1 olmalidir.")
        if max_pages < 1:
            raise ValueError("max_pages >= 1 olmalidir.")

        current_cursor = cursor
        seen_cursors = set()
        if current_cursor is not None:
            seen_cursors.add(current_cursor)

        all_objects = []
        page_payloads = []
        last_raw = b""
        last_url = self.source.endpoint_url
        last_status = 200
        total_attempts = 0
        final_more = False
        final_next = None

        for _ in range(max_pages):
            params = {"limit": limit}
            if current_cursor is not None:
                params["next"] = current_cursor
            url = f"{self.source.endpoint_url}?{urlencode(params)}"
            result = client.get(
                url,
                headers={"Accept": "application/taxii+json;version=2.1"},
                min_interval_sec=self.source.min_interval_sec,
                cooldown_sec=self.source.cooldown_sec,
                allow_redirects=self.source.allow_redirects,
                expected_content_types=("application/taxii+json",),
            )
            last_raw = result.raw_bytes
            last_url = url
            last_status = result.status
            total_attempts += result.attempts

            objs, more, next_token = parse_taxii_envelope(result.raw_bytes, limit=limit)
            if more and next_token in seen_cursors:
                raise RuntimeError(f"TAXII sayfalama sonsuz dongusu tespit edildi (tekrarlanan next token: {next_token[:32]}).")

            evidence = RawFetchEvidence(
                request_url=url,
                http_status=result.status,
                attempts=result.attempts,
                raw_sha256=sha256_hex(result.raw_bytes),
                raw_size_bytes=len(result.raw_bytes),
                raw_bytes=result.raw_bytes if self.source.store_raw_content else b"",
                requested_cursor=current_cursor,
                next_cursor=next_token,
                more=more,
            )

            if objs:
                all_objects.extend(objs)
                for raw_text, digest, count in build_pipeline_pages(objs):
                    page_payloads.append(
                        PagePayload(
                            raw_json_text=raw_text,
                            normalized_sha256=digest,
                            object_count=count,
                            evidence=evidence,
                        )
                    )

            final_more = more
            final_next = next_token
            if not more:
                break
            seen_cursors.add(next_token)
            current_cursor = next_token

        return CollectionBatch(
            source=self.source,
            request_url=last_url,
            raw_bytes=last_raw,
            http_status=last_status,
            attempts=total_attempts,
            objects=all_objects,
            pages=page_payloads,
            next_cursor=final_next,
            has_more=final_more,
            empty_valid=(len(all_objects) == 0 and not final_more),
            stats={
                "pages_fetched": len(page_payloads) if page_payloads else 1,
                "sampled_count": len(all_objects),
                "has_more": final_more,
            },
        )


def _single_fetch_batch(
    source: SourceConfig,
    result,
    objects: list,
    stats: dict,
) -> CollectionBatch:
    evidence = RawFetchEvidence(
        request_url=source.endpoint_url,
        http_status=result.status,
        attempts=result.attempts,
        raw_sha256=sha256_hex(result.raw_bytes),
        raw_size_bytes=len(result.raw_bytes),
        raw_bytes=result.raw_bytes if source.store_raw_content else b"",
    )
    pages = [
        PagePayload(
            raw_json_text=raw_text,
            normalized_sha256=digest,
            object_count=count,
            evidence=evidence,
        )
        for raw_text, digest, count in build_pipeline_pages(objects)
    ]
    return CollectionBatch(
        source=source,
        request_url=source.endpoint_url,
        raw_bytes=result.raw_bytes,
        http_status=result.status,
        attempts=result.attempts,
        objects=objects,
        pages=pages,
        empty_valid=(len(objects) == 0),
        stats=stats,
    )


class FeodoOsintAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT, cursor=None, max_pages=1) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "text/csv,text/plain,*/*"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects, stats = normalize_feodo_csv(result.raw_bytes, registry=registry, limit=limit, return_stats=True)
        return _single_fetch_batch(self.source, result, objects, stats)


class SansRssAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT, cursor=None, max_pages=1) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "application/rss+xml,application/xml,text/xml,*/*"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects, stats = normalize_sans_rss(result.raw_bytes, registry=registry, limit=limit, return_stats=True)
        return _single_fetch_batch(self.source, result, objects, stats)


# Geriye donuk sinif adi uyumlulugu
CisaRssAdapter = SansRssAdapter


class CisaKevApiAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT, cursor=None, max_pages=1) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "application/json"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects, stats = normalize_cisa_kev_json(result.raw_bytes, registry=registry, limit=limit, return_stats=True)
        return _single_fetch_batch(self.source, result, objects, stats)




class NvdApiAdapter(BaseAdapter):
    MAX_WINDOW_DAYS = 120

    @staticmethod
    def _parse_iso(value: str):
        if not value:
            return None
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            return None

    @staticmethod
    def _fmt_nvd(dt: datetime) -> str:
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def collect(
        self,
        client: SafeHttpClient,
        registry: StableUuidV4Registry,
        limit: int = DEFAULT_ITEM_LIMIT,
        cursor=None,
        max_pages: int = DEFAULT_MAX_PAGES,
        start_index: int = 0,
        last_mod_start: str = None,
        window_end: str = None,
        now_dt=None,
    ) -> CollectionBatch:
        page_size = max(1, min(int(limit or DEFAULT_ITEM_LIMIT), 100))
        if now_dt is None:
            now_dt = datetime.now(timezone.utc)
        else:
            now_dt = now_dt.replace(tzinfo=timezone.utc) if now_dt.tzinfo is None else now_dt.astimezone(timezone.utc)

        cur_index = max(0, int(start_index or 0))
        saved_mod_dt = self._parse_iso(last_mod_start)
        saved_window_end_dt = self._parse_iso(window_end)

        # Tarih araligi bilgisi bulunmayan veya bozuk olan eski artimli offset degerleri sifirlanir
        if saved_mod_dt is not None:
            if cur_index > 0:
                if (
                    saved_window_end_dt is None
                    or saved_window_end_dt < saved_mod_dt
                    or (saved_window_end_dt - saved_mod_dt) > timedelta(days=self.MAX_WINDOW_DAYS)
                ):
                    cur_index = 0
                    saved_window_end_dt = None
            else:
                saved_window_end_dt = None
        else:
            if last_mod_start is not None and str(last_mod_start).strip() != "":
                cur_index = 0
            saved_window_end_dt = None

        window_start_dt = saved_mod_dt
        window_end_dt = None
        if window_start_dt is not None:
            if cur_index > 0 and saved_window_end_dt is not None:
                window_end_dt = saved_window_end_dt
            else:
                max_end_dt = window_start_dt + timedelta(days=self.MAX_WINDOW_DAYS)
                window_end_dt = min(now_dt, max_end_dt)
                if window_end_dt < window_start_dt:
                    window_end_dt = window_start_dt

        mod_start_param = self._fmt_nvd(window_start_dt) if window_start_dt is not None else None
        mod_end_param = self._fmt_nvd(window_end_dt) if window_end_dt is not None else None

        seen_indices = set()
        seen_cves = set()
        pages_fetched = 0
        all_objects = []
        all_pages = []
        total_available = 0
        skipped_invalid = 0
        changed_available = 0
        last_result = None
        total_results = 0
        has_more = False
        next_index = cur_index
        committed_last_mod_end = last_mod_start
        committed_window_end = mod_end_param if (cur_index > 0 and mod_end_param) else None

        while pages_fetched < max(1, int(max_pages or 1)):
            if cur_index in seen_indices:
                raise RuntimeError(f"NVD sayfalama dongu korumasi tetiklendi: startIndex={cur_index}")
            seen_indices.add(cur_index)

            params = {"resultsPerPage": page_size, "startIndex": cur_index}
            if mod_start_param and mod_end_param:
                params["lastModStartDate"] = mod_start_param
                params["lastModEndDate"] = mod_end_param

            url = f"{self.source.endpoint_url}?{urlencode(params)}"
            result = client.get(
                url,
                headers={"Accept": "application/json"},
                min_interval_sec=self.source.min_interval_sec,
                cooldown_sec=self.source.cooldown_sec,
                allow_redirects=self.source.allow_redirects,
            )
            last_result = result
            pages_fetched += 1

            raw_payload = json.loads(result.raw_bytes.decode("utf-8-sig"))
            if not isinstance(raw_payload, dict) or not isinstance(raw_payload.get("vulnerabilities"), list):
                raise ValueError("Gecersiz NVD API yaniti: 'vulnerabilities' listesi eksik.")

            if "startIndex" not in raw_payload:
                raise ValueError("Gecersiz NVD API yaniti: 'startIndex' alani eksik.")
            resp_start_index = raw_payload["startIndex"]
            if isinstance(resp_start_index, bool) or not isinstance(resp_start_index, int) or resp_start_index != cur_index:
                raise ValueError(
                    f"NVD API beklenmeyen startIndex dondurdu: beklenen={cur_index}, gelen={resp_start_index!r}"
                )

            if "totalResults" not in raw_payload:
                raise ValueError("Gecersiz NVD API yaniti: 'totalResults' alani eksik.")
            raw_total = raw_payload["totalResults"]
            if isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 0:
                raise ValueError(f"Gecersiz NVD API 'totalResults' degeri: {raw_total!r}")

            vulns = raw_payload["vulnerabilities"]
            total_results = raw_total
            received_count = len(vulns)

            if received_count > page_size:
                raise ValueError(
                    f"NVD API istenen limitten ({page_size}) fazla kayit ({received_count}) dondurdu; startIndex ilerletilmedi."
                )

            if received_count == 0:
                if total_results > cur_index:
                    raise ValueError(
                        f"NVD API totalResults={total_results} iken startIndex={cur_index} icin bos sayfa dondurdu."
                    )
                has_more = False
                next_index = 0
                committed_last_mod_end = mod_end_param if mod_end_param else self._fmt_nvd(now_dt)
                committed_window_end = None
                break

            if total_results == 0:
                raise ValueError("NVD API totalResults=0 iken kayit dondurdu.")

            objects, stats = normalize_nvd_json(result.raw_bytes, registry=registry, limit=page_size, return_stats=True)
            if stats.get("skipped_invalid", 0) > 0:
                raise ValueError(
                    f"NVD API sayfasinda gecersiz veya tekrarlanan kayit tespit edildi (skipped_invalid={stats['skipped_invalid']}); ilerleme guncellenmedi."
                )

            page_cves = [obj["name"] for obj in objects if obj.get("type") == "vulnerability"]
            if len(page_cves) != received_count:
                raise ValueError(
                    f"NVD API sayfa kayit sayisi uyusmuyor: gelen={received_count}, normalize={len(page_cves)}"
                )
            dup_cve = next((c for c in page_cves if c in seen_cves), None)
            if dup_cve is not None:
                raise ValueError(
                    f"NVD API sayfalar arasi tekrarlanan CVE dondurdu ({dup_cve}); ilerleme guncellenmedi."
                )
            seen_cves.update(page_cves)

            total_available += stats["total_available"]
            skipped_invalid += stats["skipped_invalid"]
            changed_available += stats["changed_available"]

            advanced = cur_index + received_count
            page_has_more = advanced < total_results

            if objects:
                all_objects.extend(objects)
                for raw_text, digest, cnt in build_pipeline_pages(objects):
                    ev = RawFetchEvidence(
                        request_url=result.url,
                        http_status=result.status,
                        attempts=result.attempts,
                        raw_sha256=sha256_hex(result.raw_bytes),
                        raw_size_bytes=len(result.raw_bytes),
                        raw_bytes=result.raw_bytes if self.source.store_raw_content else b"",
                        requested_cursor=str(cur_index),
                        next_cursor=str(advanced) if page_has_more else None,
                        more=page_has_more,
                    )
                    all_pages.append(PagePayload(raw_text, digest, cnt, ev))

            if page_has_more:
                has_more = True
                next_index = advanced
                cur_index = advanced
                committed_last_mod_end = last_mod_start
                committed_window_end = mod_end_param
            else:
                has_more = False
                next_index = 0
                committed_last_mod_end = mod_end_param if mod_end_param else self._fmt_nvd(now_dt)
                committed_window_end = None
                break

        stats_summary = {
            "pages_fetched": pages_fetched,
            "total_available": total_available,
            "sampled_count": len(all_objects),
            "skipped_invalid": skipped_invalid,
            "changed_available": changed_available,
            "start_index": start_index,
            "next_start_index": next_index,
            "total_results": total_results if last_result else 0,
            "last_mod_start_date": mod_start_param,
            "last_mod_end_date": committed_last_mod_end,
            "window_end_date": committed_window_end,
        }
        empty_valid = (
            len(all_pages) == 0
            and total_results <= cur_index
            and last_result is not None
            and last_result.status == 200
        )
        return CollectionBatch(
            source=self.source,
            request_url=last_result.url if last_result else self.source.endpoint_url,
            http_status=last_result.status if last_result else 0,
            attempts=last_result.attempts if last_result else 0,
            raw_bytes=last_result.raw_bytes if last_result else b"",
            objects=all_objects,
            pages=all_pages,
            has_more=has_more,
            next_cursor=str(next_index) if has_more else None,
            stats=stats_summary,
            empty_valid=empty_valid,
            next_start_index=next_index,
            last_mod_end=committed_last_mod_end,
            window_end=committed_window_end,
        )
ADAPTER_MAP = {
    "nvd_api": NvdApiAdapter,
    "mitre_taxii": MitreTaxiiAdapter,
    "feodo_osint": FeodoOsintAdapter,
    "sans_isc_rss": SansRssAdapter,
    "cisa_rss": SansRssAdapter,
    "cisa_kev_api": CisaKevApiAdapter,
}


def get_adapter(source: SourceConfig) -> BaseAdapter:
    cls = ADAPTER_MAP.get(source.adapter)
    if cls is None:
        raise ValueError(f"Bilinmeyen adaptor: {source.adapter}")
    return cls(source)