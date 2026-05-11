import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app import models
from .source_manager import build_adapters_for_indicator

logger = logging.getLogger(__name__)


def query_local_cache(db: Session, indicator: str, indicator_type: str):
    now = datetime.utcnow()
    return (
        db.query(models.ThreatIntel)
        .filter(models.ThreatIntel.indicator == indicator)
        .filter(models.ThreatIntel.indicator_type == indicator_type)
        .filter(
            or_(
                models.ThreatIntel.expires_at.is_(None),
                models.ThreatIntel.expires_at >= now,
            )
        )
        .order_by(models.ThreatIntel.fetched_at.desc(), models.ThreatIntel.id.desc())
        .all()
    )


def save_intel_records(db: Session, records: list[dict]):
    if not records:
        return

    keys = {
        (
            record["indicator"],
            record["indicator_type"],
            record["source_name"],
        )
        for record in records
    }

    indicators = {k[0] for k in keys}
    indicator_types = {k[1] for k in keys}
    source_names = {k[2] for k in keys}

    existing_rows = (
        db.query(models.ThreatIntel)
        .filter(models.ThreatIntel.indicator.in_(indicators))
        .filter(models.ThreatIntel.indicator_type.in_(indicator_types))
        .filter(models.ThreatIntel.source_name.in_(source_names))
        .all()
    )

    existing_map = {
        (row.indicator, row.indicator_type, row.source_name): row
        for row in existing_rows
    }

    for record in records:
        key = (
            record["indicator"],
            record["indicator_type"],
            record["source_name"],
        )
        row = existing_map.get(key)

        if row:
            row.severity = record.get("severity", "unknown")
            row.summary = record.get("summary", "")
            row.raw_json = json.dumps(record.get("raw_json", {}), ensure_ascii=False)
            row.fetched_at = record.get("fetched_at")
            row.expires_at = record.get("expires_at")
        else:
            db.add(
                models.ThreatIntel(
                    indicator=record["indicator"],
                    indicator_type=record["indicator_type"],
                    source_name=record["source_name"],
                    severity=record.get("severity", "unknown"),
                    summary=record.get("summary", ""),
                    raw_json=json.dumps(record.get("raw_json", {}), ensure_ascii=False),
                    fetched_at=record.get("fetched_at"),
                    expires_at=record.get("expires_at"),
                )
            )

    db.commit()


def update_source_runtime_status(
    db: Session,
    source_config_id: int | None,
    *,
    status: str,
    error_message: str | None = None,
):
    if not source_config_id:
        return

    row = db.query(models.SourceConfig).filter(models.SourceConfig.id == source_config_id).first()
    if not row:
        return

    if hasattr(row, "last_status"):
        row.last_status = status
    if hasattr(row, "last_error"):
        row.last_error = (error_message[:500] if error_message else None)

    db.commit()


def _build_failed_source(adapter, exc: Exception) -> dict:
    source_type = getattr(adapter.config, "source_type", None) if getattr(adapter, "config", None) else None
    source_name = getattr(adapter.config, "name", None) if getattr(adapter, "config", None) else None

    return {
        "source_type": source_type or adapter.__class__.__name__,
        "source_name": source_name or source_type or adapter.__class__.__name__,
        "error": str(exc),
    }


def _run_adapter_with_retry(adapter, indicator: str, indicator_type: str) -> dict:
    retries = adapter.get_retry_times() if hasattr(adapter, "get_retry_times") else 0
    attempts = max(1, retries + 1)

    last_exc = None
    for _ in range(attempts):
        try:
            return adapter.query(indicator, indicator_type)
        except ValueError:
            raise
        except Exception as exc:
            last_exc = exc

    if last_exc:
        raise last_exc

    raise RuntimeError("未知适配器执行失败")


def aggregate_external(db: Session, indicator: str, indicator_type: str) -> dict:
    adapters = build_adapters_for_indicator(db, indicator_type)

    if not adapters:
        return {
            "results": [],
            "failed_sources": [],
        }

    valid_results: list[dict] = []
    failed_sources: list[dict] = []

    with ThreadPoolExecutor(max_workers=max(1, len(adapters))) as executor:
        futures = {
            executor.submit(_run_adapter_with_retry, adapter, indicator, indicator_type): adapter
            for adapter in adapters
        }

        for future in as_completed(futures):
            adapter = futures[future]
            source_config_id = getattr(adapter.config, "id", None) if getattr(adapter, "config", None) else None

            try:
                item = future.result()
                if item:
                    valid_results.append(item)

                update_source_runtime_status(
                    db,
                    source_config_id,
                    status="ok",
                    error_message=None,
                )
            except Exception as exc:
                logger.exception(
                    "External source query failed: %s, indicator=%s, type=%s, error=%s",
                    type(adapter).__name__,
                    indicator,
                    indicator_type,
                    exc,
                )
                update_source_runtime_status(
                    db,
                    source_config_id,
                    status="error",
                    error_message=str(exc),
                )
                failed_sources.append(_build_failed_source(adapter, exc))

    if valid_results:
        save_intel_records(db, valid_results)

    return {
        "results": valid_results,
        "failed_sources": failed_sources,
    }