import json

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user
from app.database import get_db
from app.schemas import BatchSearchRequest, SearchRequest
from app.services.indicator import detect_indicator_type, normalize_indicator
from app.services.intel_service import aggregate_external, query_local_cache
from app.services.result_formatter import (
    format_search_response,
    normalize_cache_rows,
    normalize_external_results,
)
from app.utils import add_audit_log

router = APIRouter(prefix="/api", tags=["search"])

MAX_BATCH_ITEMS = 100


def build_history_snapshot(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False)


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen = set()
    output = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        output.append(item)
    return output


def _normalize_batch_inputs(indicators: list[str]) -> list[str]:
    cleaned = []
    for raw_item in indicators:
        normalized = normalize_indicator(raw_item)
        if not normalized:
            continue
        cleaned.append(normalized)

    cleaned = _dedupe_preserve_order(cleaned)

    if len(cleaned) > MAX_BATCH_ITEMS:
        raise HTTPException(
            status_code=400,
            detail=f"批量查询最多支持 {MAX_BATCH_ITEMS} 条有效指标",
        )

    return cleaned


def _build_single_search_response(db: Session, indicator: str) -> dict:
    indicator_type = detect_indicator_type(indicator)
    if indicator_type == "unknown":
        raise HTTPException(
            status_code=400,
            detail="不支持的指标格式，请输入 IPv4/IPv6、域名、URL、MD5/SHA1/SHA256、邮箱或文件名",
        )

    cache_rows = query_local_cache(db, indicator, indicator_type)
    cache_hit = len(cache_rows) > 0

    if cache_hit:
        results = normalize_cache_rows(cache_rows)
        failed_sources = []
    else:
        external_bundle = aggregate_external(db, indicator, indicator_type)
        results = normalize_external_results(external_bundle.get("results", []))
        failed_sources = external_bundle.get("failed_sources", [])

    response_data = format_search_response(
        indicator=indicator,
        indicator_type=indicator_type,
        raw_results=results,
        cache_hit=cache_hit,
        failed_sources=failed_sources,
    )
    return response_data


@router.post("/search")
def api_search(
    payload: SearchRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="unauthorized")

    indicator = normalize_indicator(payload.indicator)
    if not indicator:
        raise HTTPException(status_code=400, detail="indicator is required")

    response_data = _build_single_search_response(db, indicator)

    history = models.QueryHistory(
        user_id=user.id,
        query_text=indicator,
        query_type=response_data["indicator_type"],
        result_count=response_data["result_count"],
        cache_hit=response_data.get("cache_hit", False),
        overall_severity=response_data.get("overall_severity", "unknown"),
        source_count=len(response_data.get("sources", [])),
        result_snapshot=build_history_snapshot(response_data),
    )
    db.add(history)

    add_audit_log(
        db,
        user.id,
        "search",
        f"查询 {indicator}，类型 {response_data['indicator_type']}，有效结果 {response_data['result_count']} 条，失败源 {response_data.get('failed_count', 0)} 个，缓存命中={response_data['cache_hit']}",
    )
    db.commit()

    return response_data


@router.post("/batch-search")
def api_batch_search(
    payload: BatchSearchRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="unauthorized")

    normalized_items = _normalize_batch_inputs(payload.indicators)
    if not normalized_items:
        raise HTTPException(status_code=400, detail="请输入至少一个有效指标")

    output = []
    unknown_count = 0
    success_count = 0
    failed_count = 0

    for indicator in normalized_items:
        indicator_type = detect_indicator_type(indicator)

        if indicator_type == "unknown":
            unknown_item = {
                "indicator": indicator,
                "indicator_type": "unknown",
                "cache_hit": False,
                "result_count": 0,
                "overall_severity": "unknown",
                "overall_severity_label": "未知",
                "sources": [],
                "results": [],
                "failed_sources": [],
                "failed_count": 0,
                "error": "不支持的指标格式，请输入 IPv4/IPv6、域名、URL、MD5/SHA1/SHA256、邮箱或文件名",
            }

            history = models.QueryHistory(
                user_id=user.id,
                query_text=indicator,
                query_type="unknown",
                result_count=0,
                cache_hit=False,
                overall_severity="unknown",
                source_count=0,
                result_snapshot=build_history_snapshot(unknown_item),
            )
            db.add(history)

            output.append(unknown_item)
            unknown_count += 1
            continue

        try:
            response_data = _build_single_search_response(db, indicator)

            history = models.QueryHistory(
                user_id=user.id,
                query_text=indicator,
                query_type=response_data["indicator_type"],
                result_count=response_data["result_count"],
                cache_hit=response_data.get("cache_hit", False),
                overall_severity=response_data.get("overall_severity", "unknown"),
                source_count=len(response_data.get("sources", [])),
                result_snapshot=build_history_snapshot(response_data),
            )
            db.add(history)

            output.append(response_data)
            success_count += 1

        except HTTPException as e:
            error_item = {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "cache_hit": False,
                "result_count": 0,
                "overall_severity": "unknown",
                "overall_severity_label": "未知",
                "sources": [],
                "results": [],
                "failed_sources": [],
                "failed_count": 0,
                "error": e.detail if hasattr(e, "detail") else str(e),
            }

            history = models.QueryHistory(
                user_id=user.id,
                query_text=indicator,
                query_type=indicator_type,
                result_count=0,
                cache_hit=False,
                overall_severity="unknown",
                source_count=0,
                result_snapshot=build_history_snapshot(error_item),
            )
            db.add(history)

            output.append(error_item)
            failed_count += 1

        except Exception as e:
            error_item = {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "cache_hit": False,
                "result_count": 0,
                "overall_severity": "unknown",
                "overall_severity_label": "未知",
                "sources": [],
                "results": [],
                "failed_sources": [],
                "failed_count": 0,
                "error": str(e),
            }

            history = models.QueryHistory(
                user_id=user.id,
                query_text=indicator,
                query_type=indicator_type,
                result_count=0,
                cache_hit=False,
                overall_severity="unknown",
                source_count=0,
                result_snapshot=build_history_snapshot(error_item),
            )
            db.add(history)

            output.append(error_item)
            failed_count += 1

    add_audit_log(
        db,
        user.id,
        "batch_search",
        f"批量查询提交 {len(payload.indicators)} 条，清洗后 {len(normalized_items)} 条，成功 {success_count} 条，未知格式 {unknown_count} 条，失败 {failed_count} 条",
    )
    db.commit()

    return {"items": output}