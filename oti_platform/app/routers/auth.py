from pathlib import Path

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models
from app.auth import SESSION_KEY, authenticate_user, hash_password
from app.database import get_db
from app.utils import add_audit_log


router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "user": None,
            "error": None,
            "success": None,
            "mode": "login",
        },
    )


@router.post("/login", response_class=HTMLResponse)
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = authenticate_user(db, username.strip(), password)

    if not user:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "user": None,
                "error": "用户名或密码错误",
                "success": None,
                "mode": "login",
            },
        )

    request.session[SESSION_KEY] = user.id

    add_audit_log(
        db,
        user.id,
        "login",
        f"用户 {user.username} 登录",
    )

    db.commit()

    return RedirectResponse(url="/", status_code=302)


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "user": None,
            "error": None,
            "success": None,
            "mode": "register",
        },
    )


@router.post("/register", response_class=HTMLResponse)
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    password_confirm: str = Form(...),
    db: Session = Depends(get_db),
):
    username_clean = username.strip()
    password_clean = password.strip()
    password_confirm_clean = password_confirm.strip()

    if len(username_clean) < 3:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "user": None,
                "error": "用户名长度不能少于 3 位",
                "success": None,
                "mode": "register",
            },
        )

    if len(password_clean) < 6:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "user": None,
                "error": "密码长度不能少于 6 位",
                "success": None,
                "mode": "register",
            },
        )

    if password_clean != password_confirm_clean:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "user": None,
                "error": "两次输入的密码不一致",
                "success": None,
                "mode": "register",
            },
        )

    new_user = models.User(
        username=username_clean,
        password_hash=hash_password(password_clean),
        role="analyst",
    )

    db.add(new_user)

    try:
        db.flush()

        add_audit_log(
            db,
            new_user.id,
            "register",
            f"新用户 {new_user.username} 注册",
        )

        db.commit()

    except IntegrityError:
        db.rollback()

        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "user": None,
                "error": "用户名已存在，请更换用户名",
                "success": None,
                "mode": "register",
            },
        )

    request.session[SESSION_KEY] = new_user.id

    return RedirectResponse(url="/", status_code=302)


@router.get("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get(SESSION_KEY)

    if user_id:
        add_audit_log(
            db,
            user_id,
            "logout",
            "用户退出登录",
        )

        db.commit()

    request.session.clear()

    return RedirectResponse(url="/login", status_code=302)