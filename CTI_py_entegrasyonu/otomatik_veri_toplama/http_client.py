"""Hata yonetimi, yeniden deneme (backoff), zaman asimi ve kalici API hiz limiti."""
import math
import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .config import DEFAULT_TIMEOUT_SEC, MAX_RESPONSE_BYTES, USER_AGENT

MAX_WAIT_SEC = 900


class RateLimitStop(RuntimeError):
    """Sunucu veya yerel rate-limit bekleme suresi siniri asildiginda firlatilir."""


class HttpFetchError(RuntimeError):
    """HTTP veya ag katmani kalici hata verdiginde firlatilir."""


@dataclass(frozen=True)
class FetchResult:
    raw_bytes: bytes
    status: int
    url: str
    headers: dict
    attempts: int


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@contextmanager
def exclusive_lock(path: Path):
    """Ayni anda iki toplayici surecinin cakismasini onleyen dosya kilidi."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as handle:
        handle.seek(0, 2)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RateLimitStop("Baska bir veri toplama sureci halen calisiyor.") from exc
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise RateLimitStop("Baska bir veri toplama sureci halen calisiyor.") from exc
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


def parse_retry_after(value, now_ts: float):
    """HTTP Retry-After basligini saniye cinsinden bekleme suresine cevirir."""
    if not value:
        return None
    text = str(value).strip()
    try:
        if text.isascii() and text.isdecimal():
            if len(text) > 12:
                return float(10**12)
            return float(int(text))
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, dt.timestamp() - now_ts)
    except (ValueError, TypeError, OverflowError):
        return None


class HostRateGate:
    """Host bazli kalici istek araligi ve HTTP 429 cooldown yonetimi."""

    def __init__(self, db_path: Path, clock=time.time, sleep=time.sleep):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.sleep = sleep
        self.db = sqlite3.connect(str(db_path), timeout=10)
        self.db.execute("PRAGMA synchronous=FULL")
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS request_gate ("
                "host TEXT PRIMARY KEY, "
                "next_allowed REAL NOT NULL, "
                "reason TEXT NOT NULL)"
            )

    def close(self):
        self.db.close()

    def _ensure_host(self, host: str):
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO request_gate VALUES (?, 0, 'initial')",
                (host,),
            )

    def get_state(self, host: str):
        self._ensure_host(host)
        return self.db.execute(
            "SELECT next_allowed, reason FROM request_gate WHERE host = ?",
            (host,),
        ).fetchone()

    def set_cooldown(self, host: str, delay_sec: float, reason: str):
        if not math.isfinite(delay_sec) or delay_sec < 0:
            raise RateLimitStop("Gecersiz cooldown degeri.")
        self._ensure_host(host)
        with self.db:
            self.db.execute(
                "UPDATE request_gate SET next_allowed = ?, reason = ? WHERE host = ?",
                (self.clock() + delay_sec, reason, host),
            )

    def wait_before_request(self, host: str, crash_cooldown: float):
        while True:
            deadline, reason = self.get_state(host)
            delay = deadline - self.clock()
            if not math.isfinite(delay):
                raise RateLimitStop("Bozuk rate-limit durumu tespit edildi.")
            if delay <= 0:
                break
            if delay > MAX_WAIT_SEC:
                raise RateLimitStop(
                    f"{host} icin kalan bekleme suresi {math.ceil(delay)} sn ({reason}); "
                    "daha sonra tekrar deneyin."
                )
            self.sleep(delay)
        self.set_cooldown(host, crash_cooldown, "in_flight_conservative_lock")


class SafeHttpClient:
    """Timeout, retry/backoff, HTTP 429/5xx ve boyut siniri korumasina sahip istemci."""

    def __init__(
        self,
        rate_gate: HostRateGate,
        opener_factory=None,
        clock=time.time,
        sleep=time.sleep,
    ):
        self.rate_gate = rate_gate
        self.opener_factory = opener_factory
        self.clock = clock
        self.sleep = sleep

    def _open(self, request: Request, timeout: int, allow_redirects: bool):
        if self.opener_factory is not None:
            return self.opener_factory(request, timeout, allow_redirects)
        opener = build_opener() if allow_redirects else build_opener(_NoRedirect())
        return opener.open(request, timeout=timeout)

    def get(
        self,
        url: str,
        headers=None,
        timeout: int = DEFAULT_TIMEOUT_SEC,
        max_retries: int = 3,
        min_interval_sec: int = 5,
        cooldown_sec: int = 60,
        allow_redirects: bool = True,
        expected_content_types=None,
    ) -> FetchResult:
        host = urlparse(url).netloc.lower()
        if not host:
            raise HttpFetchError(f"Gecersiz URL: {url}")

        req_headers = {"User-Agent": USER_AGENT}
        if headers:
            req_headers.update(headers)
        request = Request(url, headers=req_headers)

        last_exc = None
        for attempt in range(1, max_retries + 1):
            self.rate_gate.wait_before_request(host, crash_cooldown=cooldown_sec)
            try:
                with self._open(request, timeout, allow_redirects) as resp:
                    status = getattr(resp, "status", 200)
                    final_url = resp.geturl() if hasattr(resp, "geturl") else url
                    if status != 200:
                        raise HttpFetchError(f"Beklenmeyen HTTP durumu: {status}")
                    if not allow_redirects and final_url != url:
                        raise HttpFetchError(f"Beklenmeyen yonlendirme: {final_url}")

                    resp_headers = dict(resp.headers.items()) if hasattr(resp, "headers") else {}
                    ctype = resp_headers.get("Content-Type", "").split(";")[0].strip().lower()
                    if expected_content_types and ctype not in expected_content_types:
                        raise HttpFetchError(
                            f"Beklenmeyen Content-Type '{ctype}' (beklenen: {expected_content_types})"
                        )

                    raw = resp.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise HttpFetchError("Yanit boyutu 32 MB sinirini asti.")

                    self.rate_gate.set_cooldown(host, min_interval_sec, "normal_spacing")
                    return FetchResult(
                        raw_bytes=raw,
                        status=status,
                        url=final_url,
                        headers=resp_headers,
                        attempts=attempt,
                    )

            except HTTPError as exc:
                last_exc = exc
                retry_hdr = exc.headers.get("Retry-After") if exc.headers else None
                retry_delay = parse_retry_after(retry_hdr, self.clock())
                code = exc.code
                try:
                    exc.close()
                except Exception:
                    pass

                if code == 429:
                    wait = max(float(cooldown_sec), (retry_delay + 1.0) if retry_delay is not None else 0.0)
                    self.rate_gate.set_cooldown(host, wait, "HTTP 429")
                    if wait > MAX_WAIT_SEC or attempt == max_retries:
                        raise RateLimitStop(
                            f"HTTP 429 rate limit ({host}), bekleme: {math.ceil(wait)} sn"
                        ) from exc
                elif code in (500, 502, 503, 504):
                    wait = max(
                        float(min_interval_sec),
                        float(2**attempt),
                        (retry_delay + 1.0) if retry_delay is not None else 0.0,
                    )
                    self.rate_gate.set_cooldown(host, wait, f"HTTP {code}")
                    if attempt == max_retries:
                        raise HttpFetchError(f"HTTP {code} hatasi {max_retries} denemede asilamadi.") from exc
                else:
                    self.rate_gate.set_cooldown(host, float(min_interval_sec), f"HTTP {code}")
                    raise HttpFetchError(f"Kalici HTTP {code} hatasi: {url}") from exc

            except (URLError, TimeoutError, ConnectionError, OSError) as exc:
                last_exc = exc
                wait = max(float(min_interval_sec), float(2**attempt))
                self.rate_gate.set_cooldown(host, wait, "network_error")
                if attempt == max_retries:
                    raise HttpFetchError(
                        f"Ag/zaman asimi hatasi ({max_retries} deneme basarisiz): {exc}"
                    ) from exc

        raise HttpFetchError(f"Istek basarisiz oldu: {last_exc}")