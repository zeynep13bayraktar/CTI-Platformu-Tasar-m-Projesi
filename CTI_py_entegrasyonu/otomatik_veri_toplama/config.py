"""Veri kaynaklari ve genel yapilandirma ayarlari (OSINT, RSS, TAXII, API)."""
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATE_DIR = BASE_DIR / "state"
STATE_DB_PATH = STATE_DIR / "pipeline_state.sqlite3"
RATE_DB_PATH = STATE_DIR / "rate_limit_state.sqlite3"
LOCK_FILE_PATH = STATE_DIR / "collector.lock"

MAX_PAGE_OBJECTS = 100
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
DEFAULT_TIMEOUT_SEC = 30
DEFAULT_ITEM_LIMIT = 10
USER_AGENT = "cti-academic-auto-collector/1.0"


@dataclass(frozen=True)
class SourceConfig:
    id: int
    code: str
    name: str
    source_type: str  # taxii | osint | rss | api
    adapter: str
    base_url: str
    endpoint_url: str
    enabled: bool
    fetch_interval_minutes: int
    redistribution_allowed: bool
    min_interval_sec: int = 5
    cooldown_sec: int = 60
    allow_redirects: bool = True


SOURCES = (
    SourceConfig(
        id=1,
        code="mitre_taxii",
        name="MITRE ATT&CK Enterprise (TAXII 2.1)",
        source_type="taxii",
        adapter="mitre_taxii",
        base_url="https://attack-taxii.mitre.org/api/v21/",
        endpoint_url=(
            "https://attack-taxii.mitre.org/api/v21/collections/"
            "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/"
        ),
        enabled=True,
        fetch_interval_minutes=720,
        redistribution_allowed=False,
        min_interval_sec=15,
        cooldown_sec=615,
        allow_redirects=False,
    ),
    SourceConfig(
        id=2,
        code="feodo_osint",
        name="abuse.ch Feodo Tracker C2 IP Blocklist (OSINT)",
        source_type="osint",
        adapter="feodo_osint",
        base_url="https://feodotracker.abuse.ch/",
        endpoint_url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        enabled=True,
        fetch_interval_minutes=60,
        redistribution_allowed=True,
        min_interval_sec=5,
        cooldown_sec=60,
    ),
    SourceConfig(
        id=3,
        code="cisa_rss",
        name="SANS Internet Storm Center Advisories (RSS)",
        source_type="rss",
        adapter="cisa_rss",
        base_url="https://isc.sans.edu/",
        endpoint_url="https://isc.sans.edu/rssfeed.xml",
        enabled=True,
        fetch_interval_minutes=120,
        redistribution_allowed=True,
        min_interval_sec=5,
        cooldown_sec=60,
    ),
    SourceConfig(
        id=4,
        code="cisa_kev_api",
        name="CISA Known Exploited Vulnerabilities (API)",
        source_type="api",
        adapter="cisa_kev_api",
        base_url="https://www.cisa.gov/",
        endpoint_url=(
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json"
        ),
        enabled=True,
        fetch_interval_minutes=360,
        redistribution_allowed=True,
        min_interval_sec=5,
        cooldown_sec=60,
    ),
)

SOURCES_BY_CODE = {s.code: s for s in SOURCES}
SOURCES_BY_ID = {s.id: s for s in SOURCES}