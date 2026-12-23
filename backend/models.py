from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON,
    String, Text, UniqueConstraint, func, text,
)
from sqlalchemy.orm import relationship

from backend.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), nullable=False, unique=True, index=True)
    display_name = Column(String(80), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="user", server_default="user")
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    scans = relationship("ScanHistory", back_populates="owner")


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    scan_type = Column(String(20), nullable=False, index=True)
    input_text = Column(Text, nullable=False)
    prediction = Column(String(30), nullable=False)
    model = Column(String(50), nullable=True)
    score = Column(Float, nullable=True)
    score_type = Column(String(50), nullable=True)
    threshold = Column(Float, nullable=True)
    report_data = Column(JSON, nullable=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    owner = relationship("User", back_populates="scans")


class ThreatIndicator(Base):
    """A URL threat indicator imported from an external intelligence feed."""
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(Text, nullable=False)
    normalized_url = Column(Text, nullable=False)
    url_hash = Column(String(64), nullable=False)
    domain = Column(String(253), nullable=False)
    source = Column(String(30), nullable=False)
    threat_type = Column(String(30), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    is_verified = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("source", "url_hash", name="uq_threat_source_url_hash"),
        Index("ix_threat_indicators_url_hash", "url_hash"),
        Index("ix_threat_indicators_domain", "domain"),
        Index("ix_threat_indicators_source_active", "source", "is_active"),
    )
