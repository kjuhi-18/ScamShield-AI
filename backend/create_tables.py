from backend.database import Base, engine
from backend.models import ScanHistory, ThreatIndicator, User  # noqa: F401

print("Creating missing database tables...")
Base.metadata.create_all(bind=engine)
print("Database tables created successfully!")
print("For an existing database, run: python -m backend.migrate_m9")
