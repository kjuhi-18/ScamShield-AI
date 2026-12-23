"""M11 migration: persist structured scan report details. Safe to run repeatedly."""
from sqlalchemy import inspect, text

from backend.database import engine
from backend.models import ScanHistory, ThreatIndicator, User  # noqa: F401

print("Applying M11 report-data migration...")
inspector = inspect(engine)
columns = {column["name"] for column in inspector.get_columns("scan_history")}
if "report_data" not in columns:
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE scan_history ADD COLUMN report_data JSON NULL"))
    print("Added scan_history.report_data.")
else:
    print("scan_history.report_data already exists.")
print("M11 migration completed.")
