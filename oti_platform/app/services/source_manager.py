import logging

from sqlalchemy.orm import Session

from app import models
from app.sources.abuseipdb import AbuseIPDBAdapter
from app.sources.alienvault_otx import AlienVaultOTXAdapter
from app.sources.circl_hashlookup import CIRCLHashlookupAdapter
from app.sources.malwarebazaar import MalwareBazaarAdapter
from app.sources.misp import MISPAdapter
from app.sources.mock_feed import MockFeedAdapter
from app.sources.urlhaus import URLhausAdapter
from app.sources.virustotal import VirusTotalAdapter

logger = logging.getLogger(__name__)

ADAPTER_REGISTRY = {
    "mock_feed": MockFeedAdapter,
    "alienvault_otx": AlienVaultOTXAdapter,
    "abuseipdb": AbuseIPDBAdapter,
    "urlhaus": URLhausAdapter,
    "circl_hashlookup": CIRCLHashlookupAdapter,
    "malwarebazaar": MalwareBazaarAdapter,
    "virustotal": VirusTotalAdapter,
    "misp": MISPAdapter,
}

ADAPTER_SCOPE = {
    # ip 统一兼容 IPv4 / IPv6
    "mock_feed": {
        "ip",
        "domain",
        "url",
        "md5",
        "sha1",
        "sha256",
        "email",
        "filename",
    },
    "alienvault_otx": {"ip", "domain", "md5", "sha1", "sha256"},
    "abuseipdb": {"ip"},
    "urlhaus": {"domain", "url"},
    "circl_hashlookup": {"md5", "sha1", "sha256"},
    "malwarebazaar": {"md5", "sha1", "sha256"},
    "virustotal": {"ip", "domain", "url", "md5", "sha1", "sha256"},
    "misp": {"ip", "domain", "url", "md5", "sha1", "sha256"},
}


def get_enabled_sources(db: Session):
    query = db.query(models.SourceConfig).filter(models.SourceConfig.enabled == True)

    if hasattr(models.SourceConfig, "priority"):
        query = query.order_by(
            models.SourceConfig.priority.asc(),
            models.SourceConfig.id.asc(),
        )
    else:
        query = query.order_by(models.SourceConfig.id.asc())

    return query.all()


def build_adapters_for_indicator(db: Session, indicator_type: str):
    configs = get_enabled_sources(db)
    adapters = []

    for cfg in configs:
        adapter_cls = ADAPTER_REGISTRY.get(cfg.source_type)
        if not adapter_cls:
            logger.warning(
                "Unknown source_type skipped: %s (id=%s)",
                cfg.source_type,
                cfg.id,
            )
            continue

        allowed_types = ADAPTER_SCOPE.get(cfg.source_type, set())
        if indicator_type not in allowed_types:
            continue

        try:
            adapters.append(adapter_cls(cfg))
        except Exception as exc:
            logger.exception(
                "Failed to initialize adapter %s(id=%s): %s",
                cfg.source_type,
                cfg.id,
                exc,
            )

    return adapters