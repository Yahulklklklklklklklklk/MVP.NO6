import os
from typing import Any

from sqlalchemy.orm import Session

from app import models
from app.auth import hash_password
from app.database import SessionLocal


def ensure_default_admin():
    db: Session = SessionLocal()
    try:
        default_username = os.getenv("DEFAULT_ADMIN_USERNAME", "admin").strip() or "admin"
        default_password = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123").strip() or "admin123"

        # 只要已经存在管理员，就不再重复初始化
        admin_exists = db.query(models.User).filter(models.User.role == "admin").first()
        if admin_exists:
            return

        existing_user = (
            db.query(models.User)
            .filter(models.User.username == default_username)
            .first()
        )

        # 已存在同名用户时，只提升为管理员，不强制重置密码
        if existing_user:
            existing_user.role = "admin"
            db.commit()
            return

        admin_user = models.User(
            username=default_username,
            password_hash=hash_password(default_password),
            role="admin",
        )
        db.add(admin_user)
        db.commit()
    finally:
        db.close()


def _bool_enabled(api_key_required: bool, api_key: str) -> bool:
    if not api_key_required:
        return True
    return bool(api_key.strip())


def _make_source(
    *,
    name: str,
    source_type: str,
    base_url: str = "",
    api_key: str = "",
    api_key_required: bool = False,
    priority: int = 100,
    timeout_seconds: int = 8,
    retry_times: int = 0,
    remark: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "source_type": source_type,
        "enabled": _bool_enabled(api_key_required, api_key),
        "base_url": base_url or None,
        "api_key": api_key or None,
        "extra_config": None,
        "priority": priority,
        "timeout_seconds": timeout_seconds,
        "retry_times": retry_times,
        "last_status": "unknown",
        "last_error": None,
        "remark": remark or None,
    }


def ensure_default_sources():
    db: Session = SessionLocal()
    try:
        otx_api_key = os.getenv("OTX_API_KEY", "").strip()
        abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

        default_sources = [
            _make_source(
                name="Mock Feed",
                source_type="mock_feed",
                priority=10,
                timeout_seconds=3,
                retry_times=0,
                remark="本地演示源，默认启用",
            ),
            _make_source(
                name="AlienVault OTX",
                source_type="alienvault_otx",
                api_key=otx_api_key,
                api_key_required=True,
                priority=20,
                timeout_seconds=8,
                retry_times=1,
                remark="默认外部源，需要 OTX_API_KEY",
            ),
            _make_source(
                name="AbuseIPDB",
                source_type="abuseipdb",
                api_key=abuseipdb_api_key,
                api_key_required=True,
                priority=30,
                timeout_seconds=8,
                retry_times=1,
                remark="默认外部源，需要 ABUSEIPDB_API_KEY",
            ),
            _make_source(
                name="URLhaus",
                source_type="urlhaus",
                priority=40,
                timeout_seconds=8,
                retry_times=1,
                remark="公开源，默认启用",
            ),
            _make_source(
                name="CIRCL Hashlookup",
                source_type="circl_hashlookup",
                priority=50,
                timeout_seconds=8,
                retry_times=1,
                remark="公开哈希查询源，默认启用",
            ),
            _make_source(
                name="MalwareBazaar",
                source_type="malwarebazaar",
                priority=60,
                timeout_seconds=8,
                retry_times=1,
                remark="公开恶意样本情报源，默认启用",
            ),
            _make_source(
                name="VirusTotal",
                source_type="virustotal",
                api_key=virustotal_api_key,
                api_key_required=True,
                priority=70,
                timeout_seconds=8,
                retry_times=1,
                remark="默认外部源，需要 VIRUSTOTAL_API_KEY",
            ),
            _make_source(
                name="MISP Community",
                source_type="misp",
                api_key=os.getenv("MISP_API_KEY", "").strip(),
                api_key_required=False,
                priority=80,
                timeout_seconds=8,
                retry_times=1,
                remark="MISP 社区源，可选启用",
            ),
        ]

        existing_names = {row.name for row in db.query(models.SourceConfig).all()}
        need_commit = False

        for item in default_sources:
            if item["name"] in existing_names:
                continue

            db.add(models.SourceConfig(**item))
            need_commit = True

        if need_commit:
            db.commit()
    finally:
        db.close()