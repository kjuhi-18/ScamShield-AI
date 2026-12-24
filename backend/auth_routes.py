from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.auth import create_access_token, get_current_user, hash_password, require_admin, verify_password
from backend.auth_schemas import (
    AuthResponse,
    LoginRequest,
    RegisterRequest,
    UserResponse,
    AdminCredentialUpdateRequest,
)
from backend.database import get_db
from backend.models import ScanHistory, User

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _auth_response(user: User) -> AuthResponse:
    return AuthResponse(access_token=create_access_token(user), user=UserResponse.model_validate(user))


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    email = body.email.lower().strip()
    if db.query(User.id).filter(func.lower(User.email) == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user = User(
        email=email,
        display_name=body.display_name.strip(),
        password_hash=hash_password(body.password),
        role="user",
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    return _auth_response(user)


@router.post("/login", response_model=AuthResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(func.lower(User.email) == body.email.lower().strip()).first()
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.", headers={"WWW-Authenticate": "Bearer"})
    return _auth_response(user)


@router.get("/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)):
    return user


admin_router = APIRouter(prefix="/admin", tags=["Administration"], dependencies=[Depends(require_admin)])


@admin_router.get("/users")
def list_users(db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.created_at.desc()).limit(500).all()
    return {"total": len(users), "users": [
        {"id": u.id, "email": u.email, "display_name": u.display_name,
         "role": u.role, "is_active": u.is_active,
         "created_at": u.created_at.isoformat() if u.created_at else None}
        for u in users
    ]}


@admin_router.patch("/users/{user_id}/status")
def update_user_status(user_id: int, is_active: bool, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == admin.id and not is_active:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own admin account.")
    target.is_active = is_active
    db.commit()
    return {"success": True, "user_id": target.id, "is_active": target.is_active}


@admin_router.get("/overview")
def admin_overview(db: Session = Depends(get_db)):
    return {
        "users": db.query(User).count(),
        "active_users": db.query(User).filter(User.is_active.is_(True)).count(),
        "total_scans": db.query(ScanHistory).count(),
        "legacy_unassigned_scans": db.query(ScanHistory).filter(ScanHistory.user_id.is_(None)).count(),
    }


@admin_router.get("/analytics")
def admin_analytics(db: Session = Depends(get_db)):
    """Aggregated system-wide metrics for the administrator dashboard."""
    from datetime import datetime, timedelta, timezone

    since = datetime.now(timezone.utc) - timedelta(days=29)
    daily = (db.query(func.date(ScanHistory.created_at), func.count(ScanHistory.id))
             .filter(ScanHistory.created_at >= since)
             .group_by(func.date(ScanHistory.created_at))
             .order_by(func.date(ScanHistory.created_at)).all())
    by_type = (db.query(ScanHistory.scan_type, func.count(ScanHistory.id))
               .group_by(ScanHistory.scan_type).all())
    by_verdict = (db.query(ScanHistory.prediction, func.count(ScanHistory.id))
                  .group_by(ScanHistory.prediction).all())
    return {
        "daily": [{"date": day.isoformat(), "count": count} for day, count in daily],
        "scan_types": [{"scan_type": str(name), "count": count} for name, count in by_type],
        "verdicts": [{"verdict": str(name), "count": count} for name, count in by_verdict],
    }
@admin_router.patch("/me/credentials")
def update_admin_credentials(
    body: AdminCredentialUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    target = db.query(User).filter(User.id == admin.id).first()

    if target is None:
        raise HTTPException(status_code=404, detail="Admin account not found.")

    if not verify_password(body.current_password, target.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    new_email = str(body.new_email).lower().strip()

    existing = db.query(User.id).filter(
        func.lower(User.email) == new_email,
        User.id != target.id
    ).first()

    if existing:
        raise HTTPException(status_code=409, detail="This email is already registered.")

    target.email = new_email
    target.password_hash = hash_password(body.new_password)

    try:
        db.commit()
        db.refresh(target)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email update failed.")

    return {
        "success": True,
        "message": "Admin credentials updated successfully.",
        "email": target.email
    }