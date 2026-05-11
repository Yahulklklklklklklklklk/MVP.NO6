from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user, hash_password, require_admin
from app.database import get_db
from app.time_utils import utc_to_local_str
from app.utils import add_audit_log

router = APIRouter(prefix="/admin", tags=["admin"])

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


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


def get_admin_user_or_redirect(request: Request, db: Session):
    user = get_current_user(request, db)
    if not user:
        return None, RedirectResponse(url="/login", status_code=302)
    if not require_admin(user):
        raise HTTPException(status_code=403, detail="forbidden")
    return user, None


@router.get("/sources")
def source_page(request: Request, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    query = db.query(models.SourceConfig)
    if hasattr(models.SourceConfig, "priority"):
        query = query.order_by(models.SourceConfig.priority.asc(), models.SourceConfig.id.asc())
    else:
        query = query.order_by(models.SourceConfig.id.asc())

    sources = query.all()

    enabled_count = sum(1 for s in sources if s.enabled)
    disabled_count = len(sources) - enabled_count

    return templates.TemplateResponse(
        "admin_sources.html",
        {
            "request": request,
            "sources": sources,
            "user": user,
            "enabled_count": enabled_count,
            "disabled_count": disabled_count,
        },
    )


@router.post("/sources/add")
def add_source(
    request: Request,
    name: str = Form(...),
    source_type: str = Form(...),
    base_url: str = Form(""),
    api_key: str = Form(""),
    enabled: str = Form("true"),
    priority: int = Form(100),
    timeout_seconds: int = Form(8),
    retry_times: int = Form(0),
    remark: str = Form(""),
    db: Session = Depends(get_db),
):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    row = models.SourceConfig(
        name=name.strip(),
        source_type=source_type.strip(),
        base_url=base_url.strip() or None,
        api_key=api_key.strip() or None,
        enabled=enabled == "true",
    )

    if hasattr(row, "priority"):
        row.priority = max(1, priority)
    if hasattr(row, "timeout_seconds"):
        row.timeout_seconds = max(1, timeout_seconds)
    if hasattr(row, "retry_times"):
        row.retry_times = max(0, retry_times)
    if hasattr(row, "remark"):
        row.remark = remark.strip() or None

    db.add(row)

    try:
        add_audit_log(
            db,
            user.id,
            "add_source",
            f"新增情报源 {row.name}，优先级={getattr(row, 'priority', '-')}",
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        add_audit_log(
            db,
            user.id,
            "add_source_failed",
            f"新增情报源失败，名称重复：{name}",
        )
        db.commit()

    return RedirectResponse(url="/admin/sources", status_code=302)


@router.post("/sources/{source_id}/toggle")
def toggle_source(source_id: int, request: Request, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    row = db.query(models.SourceConfig).filter(models.SourceConfig.id == source_id).first()
    if row:
        row.enabled = not row.enabled
        add_audit_log(
            db,
            user.id,
            "toggle_source",
            f"切换情报源 {row.name} 状态为 {row.enabled}",
        )
        db.commit()

    return RedirectResponse(url="/admin/sources", status_code=302)


@router.post("/sources/{source_id}/update")
def update_source(
    source_id: int,
    request: Request,
    name: str = Form(...),
    source_type: str = Form(...),
    base_url: str = Form(""),
    api_key: str = Form(""),
    enabled: str = Form("true"),
    priority: int = Form(100),
    timeout_seconds: int = Form(8),
    retry_times: int = Form(0),
    remark: str = Form(""),
    db: Session = Depends(get_db),
):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    row = db.query(models.SourceConfig).filter(models.SourceConfig.id == source_id).first()
    if row:
        old_name = row.name

        row.name = name.strip()
        row.source_type = source_type.strip()
        row.base_url = base_url.strip() or None
        row.api_key = api_key.strip() or None
        row.enabled = enabled == "true"

        if hasattr(row, "priority"):
            row.priority = max(1, priority)
        if hasattr(row, "timeout_seconds"):
            row.timeout_seconds = max(1, timeout_seconds)
        if hasattr(row, "retry_times"):
            row.retry_times = max(0, retry_times)
        if hasattr(row, "remark"):
            row.remark = remark.strip() or None

        try:
            add_audit_log(
                db,
                user.id,
                "update_source",
                f"修改情报源 {old_name} -> {row.name}，优先级={getattr(row, 'priority', '-')}",
            )
            db.commit()
        except IntegrityError:
            db.rollback()
            add_audit_log(
                db,
                user.id,
                "update_source_failed",
                f"修改情报源失败，名称重复：{name}",
            )
            db.commit()

    return RedirectResponse(url="/admin/sources", status_code=302)


@router.post("/sources/{source_id}/delete")
def delete_source(source_id: int, request: Request, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    row = db.query(models.SourceConfig).filter(models.SourceConfig.id == source_id).first()
    if row:
        source_name = row.name
        db.delete(row)
        add_audit_log(
            db,
            user.id,
            "delete_source",
            f"删除情报源 {source_name}",
        )
        db.commit()

    return RedirectResponse(url="/admin/sources", status_code=302)


@router.get("/users")
def users_page(request: Request, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    users = db.query(models.User).order_by(models.User.id.asc()).all()

    for item in users:
        item.created_at_display = utc_to_local_str(item.created_at) if item.created_at else "-"

    return templates.TemplateResponse(
        "admin_users.html",
        {
            "request": request,
            "users": users,
            "user": user,
        },
    )


@router.post("/users/add")
def add_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    db: Session = Depends(get_db),
):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    row = models.User(
        username=username.strip(),
        password_hash=hash_password(password.strip()),
        role=role.strip(),
    )
    db.add(row)

    try:
        add_audit_log(db, user.id, "add_user", f"新增用户 {row.username}")
        db.commit()
    except IntegrityError:
        db.rollback()
        add_audit_log(
            db,
            user.id,
            "add_user_failed",
            f"新增用户失败，用户名重复：{username}",
        )
        db.commit()

    return RedirectResponse(url="/admin/users", status_code=302)


@router.post("/users/{target_user_id}/update")
def update_user(
    target_user_id: int,
    request: Request,
    username: str = Form(...),
    role: str = Form(...),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    target = db.query(models.User).filter(models.User.id == target_user_id).first()
    if target:
        old_username = target.username
        target.username = username.strip()
        target.role = role.strip()

        if password.strip():
            target.password_hash = hash_password(password.strip())

        try:
            add_audit_log(
                db,
                user.id,
                "update_user",
                f"修改用户 {old_username} -> {target.username}",
            )
            db.commit()
        except IntegrityError:
            db.rollback()
            add_audit_log(
                db,
                user.id,
                "update_user_failed",
                f"修改用户失败，用户名重复：{username}",
            )
            db.commit()

    return RedirectResponse(url="/admin/users", status_code=302)


@router.post("/users/{target_user_id}/delete")
def delete_user(target_user_id: int, request: Request, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    target = db.query(models.User).filter(models.User.id == target_user_id).first()
    if target:
        if target.id == user.id:
            add_audit_log(
                db,
                user.id,
                "delete_user_blocked",
                "管理员尝试删除当前登录账号，被阻止",
            )
            db.commit()
            return RedirectResponse(url="/admin/users", status_code=302)

        username = target.username
        db.delete(target)
        add_audit_log(
            db,
            user.id,
            "delete_user",
            f"删除用户 {username}",
        )
        db.commit()

    return RedirectResponse(url="/admin/users", status_code=302)


@router.get("/audit-logs")
def audit_logs_page(request: Request, page: int = 1, db: Session = Depends(get_db)):
    user, redirect = get_admin_user_or_redirect(request, db)
    if redirect:
        return redirect

    base_query = db.query(models.AuditLog).order_by(
        models.AuditLog.created_at.desc(),
        models.AuditLog.id.desc(),
    )

    pager = paginate_query(base_query, page=page, per_page=20)
    logs = pager["items"]

    for log in logs:
        log.created_at_display = utc_to_local_str(log.created_at) if log.created_at else "-"

    user_ids = list({log.user_id for log in logs if log.user_id})
    user_map = {}
    if user_ids:
        rows = db.query(models.User).filter(models.User.id.in_(user_ids)).all()
        user_map = {row.id: row.username for row in rows}

    return templates.TemplateResponse(
        "admin_audit_logs.html",
        {
            "request": request,
            "logs": logs,
            "user": user,
            "user_map": user_map,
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