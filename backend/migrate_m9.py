"""Run once after deploying M9 code. Safe for existing scan_history rows."""
from sqlalchemy import inspect, text

from backend.database import Base, engine
from backend.models import ScanHistory, ThreatIndicator, User  # noqa: F401

print("Creating missing M9 tables...")
Base.metadata.create_all(bind=engine)

inspector = inspect(engine)
columns = {column["name"] for column in inspector.get_columns("scan_history")}
if "user_id" not in columns:
    print("Adding nullable scan_history.user_id (existing rows remain unassigned)...")
    with engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE scan_history ADD COLUMN user_id INTEGER NULL "
            "REFERENCES users(id) ON DELETE SET NULL"
        ))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_scan_history_user_id ON scan_history(user_id)"
        ))
else:
    print("scan_history.user_id already exists.")

print("M9 database migration completed.")
