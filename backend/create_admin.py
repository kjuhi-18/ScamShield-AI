"""Create the first admin from environment variables; never expose this publicly."""
import os

from sqlalchemy import func

from backend.auth import hash_password
from backend.database import SessionLocal
from backend.models import User

email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
display_name = os.getenv("BOOTSTRAP_ADMIN_NAME", "ScamShield Administrator").strip()

if not email or not password:
    raise SystemExit("Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD before running this command.")
if len(password) < 12:
    raise SystemExit("Admin password must contain at least 12 characters.")

with SessionLocal() as db:
    existing = db.query(User).filter(func.lower(User.email) == email).first()
    if existing:
        if existing.role != "admin":
            raise SystemExit("This email already belongs to a non-admin account. Refusing automatic privilege escalation.")
        print("Admin account already exists; no changes made.")
    else:
        db.add(User(email=email, display_name=display_name, password_hash=hash_password(password), role="admin", is_active=True))
        db.commit()
        print(f"Admin account created for {email}.")
