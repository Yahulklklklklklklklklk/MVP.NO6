import json
from pathlib import Path
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user
from app.database import get_db
from app.time_utils import utc_to_local_str


router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def parse_any_dt(value):
    if not value:
        return None

    if isinstance(value, datetime):
        return value

    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(text)
        except Exception:
            return None

    return None


def paginate_query(query, page: int, per_page: int = 20):
    page = max(page, 1)

    total = query.count()
    total_pages = max((total + per_page - 1) // per_page, 1)

    if page > total_pages:
        page = total_pages

    items = query.offset((page - 1) * per_page).limit(per_page).all()

    return {
        "items": items,
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
        "prev_page": page - 1,
        "next_page": page + 1,
    }


def get_hot_search_items(db: Session, limit: int = 6):
    """
    首页情报热搜统计。

    统计范围：
    - 全部用户的查询历史记录

    排序规则：
    1. 查询次数越多，排名越靠前
    2. 查询次数相同，最近查询时间越新的越靠前
    """
    rows = (
        db.query(
            models.QueryHistory.query_text.label("indicator"),
            models.QueryHistory.query_type.label("indicator_type"),
            func.count(models.QueryHistory.id).label("search_count"),
            func.max(models.QueryHistory.queried_at).label("last_queried_at"),
        )
        .group_by(
            models.QueryHistory.query_text,
            models.QueryHistory.query_type,
        )
        .order_by(
            func.count(models.QueryHistory.id).desc(),
            func.max(models.QueryHistory.queried_at).desc(),
        )
        .limit(limit)
        .all()
    )

    hot_items = []

    for index, row in enumerate(rows):
        last_dt = row.last_queried_at

        hot_items.append(
            {
                "rank": index + 1,
                "indicator": row.indicator,
                "indicator_type": row.indicator_type,
                "search_count": int(row.search_count or 0),
                "last_queried_at": last_dt.isoformat() if last_dt else None,
                "last_queried_at_display": utc_to_local_str(last_dt) if last_dt else "-",
            }
        )

    return hot_items


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)

    if not user:
        return RedirectResponse(url="/login", status_code=302)

    hot_items = get_hot_search_items(db, limit=6)

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "user": user,
            "hot_items": hot_items,
        },
    )


@router.get("/api/hot-searches")
def api_hot_searches(request: Request, db: Session = Depends(get_db)):
    """
    首页热搜刷新接口。

    用途：
    - 用户完成单条查询后刷新热搜
    - 用户完成批量查询后刷新热搜
    - 不需要刷新整个页面
    """
    user = get_current_user(request, db)

    if not user:
        return JSONResponse(
            status_code=401,
            content={
                "items": [],
                "detail": "未登录",
            },
        )

    hot_items = get_hot_search_items(db, limit=6)

    return {
        "items": hot_items,
    }


@router.get("/history")
def history(request: Request, page: int = 1, db: Session = Depends(get_db)):
    user = get_current_user(request, db)

    if not user:
        return RedirectResponse(url="/login", status_code=302)

    base_query = (
        db.query(models.QueryHistory)
        .filter(models.QueryHistory.user_id == user.id)
        .order_by(models.QueryHistory.queried_at.desc(), models.QueryHistory.id.desc())
    )

    pager = paginate_query(base_query, page=page, per_page=20)
    histories = pager["items"]

    for item in histories:
        item.queried_at_display = utc_to_local_str(item.queried_at) if item.queried_at else "-"

    return templates.TemplateResponse(
        "history.html",
        {
            "request": request,
            "user": user,
            "histories": histories,
            "page": pager["page"],
            "per_page": pager["per_page"],
            "total": pager["total"],
            "total_pages": pager["total_pages"],
            "has_prev": pager["has_prev"],
            "has_next": pager["has_next"],
            "prev_page": pager["prev_page"],
            "next_page": pager["next_page"],
        },
    )


@router.get("/history/{history_id}")
def history_detail(history_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)

    if not user:
        return RedirectResponse(url="/login", status_code=302)

    history = (
        db.query(models.QueryHistory)
        .filter(models.QueryHistory.id == history_id)
        .filter(models.QueryHistory.user_id == user.id)
        .first()
    )

    if not history:
        raise HTTPException(status_code=404, detail="查询记录不存在")

    history.queried_at_display = utc_to_local_str(history.queried_at) if history.queried_at else "-"

    snapshot = {}

    if history.result_snapshot:
        try:
            snapshot = json.loads(history.result_snapshot)
        except Exception:
            snapshot = {}

    results = snapshot.get("results", []) if isinstance(snapshot, dict) else []

    for item in results:
        fetched_dt = parse_any_dt(item.get("fetched_at"))
        expires_dt = parse_any_dt(item.get("expires_at"))

        item["fetched_at_display"] = utc_to_local_str(fetched_dt) if fetched_dt else "-"
        item["expires_at_display"] = utc_to_local_str(expires_dt) if expires_dt else "-"

        raw_json = item.get("raw_json")

        try:
            if isinstance(raw_json, str):
                raw_obj = json.loads(raw_json)
            else:
                raw_obj = raw_json

            item["raw_json_pretty"] = json.dumps(
                raw_obj,
                ensure_ascii=False,
                indent=2,
            )

        except Exception:
            if isinstance(raw_json, str):
                item["raw_json_pretty"] = raw_json
            else:
                item["raw_json_pretty"] = json.dumps(
                    raw_json or {},
                    ensure_ascii=False,
                    indent=2,
                )

    return templates.TemplateResponse(
        "history_detail.html",
        {
            "request": request,
            "user": user,
            "history": history,
            "snapshot": snapshot,
            "results": results,
        },
    )