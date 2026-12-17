"""Secilen OSINT, RSS, API ve TAXII kaynaklari icin veri toplama adaptorleri."""
from dataclasses import dataclass
from urllib.parse import urlencode

from .config import DEFAULT_ITEM_LIMIT, SourceConfig
from .http_client import SafeHttpClient
from .normalizer import (
    StableUuidV4Registry,
    build_pipeline_pages,
    normalize_cisa_kev_json,
    normalize_cisa_rss,
    normalize_feodo_csv,
    normalize_mitre_taxii,
)


@dataclass(frozen=True)
class CollectionBatch:
    source: SourceConfig
    request_url: str
    raw_bytes: bytes
    http_status: int
    attempts: int
    objects: list
    pages: list  # [(raw_json_text, sha256_hex, count), ...]


class BaseAdapter:
    def __init__(self, source: SourceConfig):
        self.source = source

    def collect(
        self,
        client: SafeHttpClient,
        registry: StableUuidV4Registry,
        limit: int = DEFAULT_ITEM_LIMIT,
    ) -> CollectionBatch:
        raise NotImplementedError


class MitreTaxiiAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT) -> CollectionBatch:
        url = f"{self.source.endpoint_url}?{urlencode({'limit': limit})}"
        result = client.get(
            url,
            headers={"Accept": "application/taxii+json;version=2.1"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
            expected_content_types=("application/taxii+json",),
        )
        objects = normalize_mitre_taxii(result.raw_bytes, limit=limit)
        pages = build_pipeline_pages(objects)
        return CollectionBatch(
            source=self.source,
            request_url=url,
            raw_bytes=result.raw_bytes,
            http_status=result.status,
            attempts=result.attempts,
            objects=objects,
            pages=pages,
        )


class FeodoOsintAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "text/csv,text/plain,*/*"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects = normalize_feodo_csv(result.raw_bytes, registry=registry, limit=limit)
        pages = build_pipeline_pages(objects)
        return CollectionBatch(
            source=self.source,
            request_url=self.source.endpoint_url,
            raw_bytes=result.raw_bytes,
            http_status=result.status,
            attempts=result.attempts,
            objects=objects,
            pages=pages,
        )


class CisaRssAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "application/rss+xml,application/xml,text/xml,*/*"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects = normalize_cisa_rss(result.raw_bytes, registry=registry, limit=limit)
        pages = build_pipeline_pages(objects)
        return CollectionBatch(
            source=self.source,
            request_url=self.source.endpoint_url,
            raw_bytes=result.raw_bytes,
            http_status=result.status,
            attempts=result.attempts,
            objects=objects,
            pages=pages,
        )


class CisaKevApiAdapter(BaseAdapter):
    def collect(self, client: SafeHttpClient, registry: StableUuidV4Registry, limit: int = DEFAULT_ITEM_LIMIT) -> CollectionBatch:
        result = client.get(
            self.source.endpoint_url,
            headers={"Accept": "application/json"},
            min_interval_sec=self.source.min_interval_sec,
            cooldown_sec=self.source.cooldown_sec,
            allow_redirects=self.source.allow_redirects,
        )
        objects = normalize_cisa_kev_json(result.raw_bytes, registry=registry, limit=limit)
        pages = build_pipeline_pages(objects)
        return CollectionBatch(
            source=self.source,
            request_url=self.source.endpoint_url,
            raw_bytes=result.raw_bytes,
            http_status=result.status,
            attempts=result.attempts,
            objects=objects,
            pages=pages,
        )


ADAPTER_MAP = {
    "mitre_taxii": MitreTaxiiAdapter,
    "feodo_osint": FeodoOsintAdapter,
    "cisa_rss": CisaRssAdapter,
    "cisa_kev_api": CisaKevApiAdapter,
}


def get_adapter(source: SourceConfig) -> BaseAdapter:
    cls = ADAPTER_MAP.get(source.adapter)
    if cls is None:
        raise ValueError(f"Bilinmeyen adaptor: {source.adapter}")
    return cls(source)