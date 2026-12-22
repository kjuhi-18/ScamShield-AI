from backend.database import Base, engine
from backend.models import ScanHistory, ThreatIndicator

print("Creating database tables...")

Base.metadata.create_all(bind=engine)

print("Database tables created successfully!")