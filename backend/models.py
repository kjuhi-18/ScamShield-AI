
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    Float,
    DateTime,
    func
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
        index=True
    )
