import json
from typing import Any

SEVERITY_ORDER = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
}

SEVERITY_LABEL = {
    "unknown": "未知",
    "low": "低危",
    "medium": "中危",
    "high": "高危",
}


def _safe_load_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except Exception:
        return {"raw": raw}


def normalize_cache_rows(rows) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(
            {
                "source_name": row.source_name,
                "indicator": row.indicator,
                "indicator_type": row.indicator_type,
                "severity": row.severity or "unknown",
                "summary": row.summary or "",
                "raw_json": _safe_load_json(row.raw_json),
                "fetched_at": row.fetched_at.isoformat() if row.fetched_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "cache": True,
            }
        )
    return results


def normalize_external_results(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for item in items:
        record = dict(item)
        record["cache"] = False
        record["severity"] = record.get("severity", "unknown")
        record["summary"] = record.get("summary", "")
        record["raw_json"] = record.get("raw_json", {})

        fetched_at = record.get("fetched_at")
        expires_at = record.get("expires_at")

        if hasattr(fetched_at, "isoformat"):
            record["fetched_at"] = fetched_at.isoformat()
        if hasattr(expires_at, "isoformat"):
            record["expires_at"] = expires_at.isoformat()

        results.append(record)

    return results


def sort_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        results,
        key=lambda x: (
            -SEVERITY_ORDER.get(x.get("severity", "unknown"), 0),
            x.get("source_name", ""),
        ),
    )


def get_overall_severity(results: list[dict[str, Any]]) -> str:
    if not results:
        return "unknown"

    severities = [item.get("severity", "unknown") for item in results]
    high_count = severities.count("high")
    medium_count = severities.count("medium")
    low_count = severities.count("low")

    if high_count >= 2:
        return "high"
    if high_count == 1 and medium_count >= 1:
        return "high"
    if high_count == 1:
        return "medium"
    if medium_count >= 2:
        return "medium"
    if medium_count == 1:
        return "medium"
    if low_count >= 1:
        return "low"
    return "unknown"


def build_result_meta(
    indicator: str,
    indicator_type: str,
    results: list[dict[str, Any]],
    cache_hit: bool,
    failed_sources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    failed_sources = failed_sources or []
    overall_severity = get_overall_severity(results)

    source_names = []
    for item in results:
        source_name = item.get("source_name", "")
        if source_name and source_name not in source_names:
            source_names.append(source_name)

    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "cache_hit": cache_hit,
        "result_count": len(results),
        "overall_severity": overall_severity,
        "overall_severity_label": SEVERITY_LABEL.get(overall_severity, "未知"),
        "sources": source_names,
        "has_high": any(item.get("severity") == "high" for item in results),
        "has_medium": any(item.get("severity") == "medium" for item in results),
        "failed_sources": failed_sources,
        "failed_count": len(failed_sources),
    }


def format_search_response(
    indicator: str,
    indicator_type: str,
    raw_results: list[dict[str, Any]],
    cache_hit: bool,
    failed_sources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    results = sort_results(raw_results)
    meta = build_result_meta(
        indicator=indicator,
        indicator_type=indicator_type,
        results=results,
        cache_hit=cache_hit,
        failed_sources=failed_sources,
    )
    return {
        "indicator": meta["indicator"],
        "indicator_type": meta["indicator_type"],
        "cache_hit": meta["cache_hit"],
        "result_count": meta["result_count"],
        "overall_severity": meta["overall_severity"],
        "overall_severity_label": meta["overall_severity_label"],
        "sources": meta["sources"],
        "results": results,
        "failed_sources": meta["failed_sources"],
        "failed_count": meta["failed_count"],
    }


def format_batch_item(
    indicator: str,
    indicator_type: str,
    raw_results: list[dict[str, Any]],
    cache_hit: bool,
    failed_sources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    results = sort_results(raw_results)
    meta = build_result_meta(
        indicator=indicator,
        indicator_type=indicator_type,
        results=results,
        cache_hit=cache_hit,
        failed_sources=failed_sources,
    )
    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "cache_hit": cache_hit,
        "result_count": meta["result_count"],
        "overall_severity": meta["overall_severity"],
        "overall_severity_label": meta["overall_severity_label"],
        "sources": meta["sources"],
        "results": results,
        "failed_sources": meta["failed_sources"],
        "failed_count": meta["failed_count"],
    }