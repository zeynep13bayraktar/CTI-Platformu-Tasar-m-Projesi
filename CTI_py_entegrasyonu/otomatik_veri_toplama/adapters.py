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
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT, cursor=None, max_pages=1) -> CollectionBatch:
        params = {"resultsPerPage": max(1, min(limit, 100))}
        url = f"{self.source.endpoint_url}?{urlencode(params)}"
        result = client.get(
            url,
            headers={"Accept": "application/json"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects, stats = normalize_nvd_json(result.raw_bytes, registry=registry, limit=limit, return_stats=True)
        return _single_fetch_batch(self.source, result, objects, stats)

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