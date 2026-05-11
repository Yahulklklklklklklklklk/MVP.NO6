from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.mysql import LONGTEXT
from sqlalchemy.orm import relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    histories = relationship(
        "QueryHistory",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    logs = relationship("AuditLog", back_populates="user")


class ThreatIntel(Base):
    __tablename__ = "threat_intel"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(255), nullable=False, index=True)
    indicator_type = Column(String(50), nullable=False, index=True)
    source_name = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), default="unknown", nullable=False)
    summary = Column(Text, nullable=True)
    raw_json = Column(LONGTEXT, nullable=True)
    fetched_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("idx_threat_intel_lookup", "indicator", "indicator_type", "expires_at"),
        Index(
            "idx_threat_intel_indicator_source_type",
            "indicator",
            "indicator_type",
            "source_name",
        ),
    )


class SourceConfig(Base):
    __tablename__ = "source_configs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    source_type = Column(String(100), nullable=False, index=True)
    enabled = Column(Boolean, default=True, nullable=False)
    base_url = Column(String(255), nullable=True)
    api_key = Column(Text, nullable=True)
    extra_config = Column(LONGTEXT, nullable=True)

    priority = Column(Integer, default=100, nullable=False)
    timeout_seconds = Column(Integer, default=8, nullable=False)
    retry_times = Column(Integer, default=0, nullable=False)
    last_status = Column(String(32), default="unknown", nullable=False)
    last_error = Column(Text, nullable=True)
    remark = Column(String(255), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_source_config_enabled_priority", "enabled", "priority"),
    )


class QueryHistory(Base):
    __tablename__ = "query_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    query_text = Column(String(255), nullable=False)
    query_type = Column(String(50), nullable=False, index=True)
    result_count = Column(Integer, default=0, nullable=False)

    cache_hit = Column(Boolean, default=False, nullable=False)
    overall_severity = Column(String(20), default="unknown", nullable=False)
    source_count = Column(Integer, default=0, nullable=False)
    result_snapshot = Column(LONGTEXT, nullable=True)

    queried_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="histories")

    __table_args__ = (
        Index("idx_query_history_user_time", "user_id", "queried_at"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="logs")

    __table_args__ = (
        Index("idx_audit_logs_time", "created_at"),
    )