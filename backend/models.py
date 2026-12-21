from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)

from backend.database import Base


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
    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )


class ThreatIndicator(Base):
    """A URL threat indicator imported from an external intelligence feed."""

    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)

    # Keep the feed's original value for traceability.
    url = Column(Text, nullable=False)

    # Canonical value used by the application during URL matching.
    normalized_url = Column(Text, nullable=False)

    # SHA-256 hex digest of normalized_url (64 characters).
    url_hash = Column(String(64), nullable=False)

    # Lowercase hostname extracted from the normalized URL.
    domain = Column(String(253), nullable=False)

    # For example: URLhaus, OpenPhish, or PhishTank.
    source = Column(String(30), nullable=False)

    # For example: phishing or malware.
    threat_type = Column(String(30), nullable=False)

    is_active = Column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    is_verified = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )

    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    __table_args__ = (
        # A feed may update an indicator, but must not insert it twice.
        UniqueConstraint(
            "source",
            "url_hash",
            name="uq_threat_source_url_hash",
        ),
        Index("ix_threat_indicators_url_hash", "url_hash"),
        Index("ix_threat_indicators_domain", "domain"),
        Index(
            "ix_threat_indicators_source_active",
            "source",
            "is_active",
        ),
    )
