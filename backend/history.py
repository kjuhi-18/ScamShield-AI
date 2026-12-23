from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import ScanHistory, User

router = APIRouter(tags=["Scan History & Analytics"])


def serialize_scan(scan):
    return {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "input_text": scan.input_text,
        "prediction": scan.prediction,
        "model": scan.model,
        "score": scan.score,
        "score_type": scan.score_type,
        "threshold": scan.threshold,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def _visible_query(db: Session, user: User):
    query = db.query(ScanHistory)
    # Legacy NULL-owner rows are intentionally visible only to admins.
    if user.role != "admin":
        query = query.filter(ScanHistory.user_id == user.id)
    return query


@router.get("/history")
def get_history(
    scan_type: str = Query(default=None, description="Filter by SMS, URL, or COMBINED"),
    verdict: str = Query(default=None, max_length=40),
    search: str = Query(default=None, max_length=300),
    from_date: datetime = Query(default=None),
    to_date: datetime = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = _visible_query(db, user)
    if scan_type:
        scan_type = scan_type.upper()
        if scan_type not in ["SMS", "URL", "COMBINED"]:
            raise HTTPException(status_code=400, detail="scan_type must be SMS, URL, or COMBINED")
        query = query.filter(ScanHistory.scan_type == scan_type)
    if verdict:
        query = query.filter(func.lower(ScanHistory.prediction) == verdict.strip().lower())
    if search:
        query = query.filter(ScanHistory.input_text.ilike(f"%{search.strip()}%"))
    if from_date:
        query = query.filter(ScanHistory.created_at >= from_date)
    if to_date:
        query = query.filter(ScanHistory.created_at <= to_date)

    total = query.count()
    scans = query.order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "limit": limit, "offset": offset, "records": [serialize_scan(scan) for scan in scans]}


@router.get("/analytics/summary")
def analytics_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = _visible_query(db, user)
    total = query.count()
    verdict_rows = query.with_entities(ScanHistory.prediction, func.count(ScanHistory.id)).group_by(ScanHistory.prediction).all()
    type_rows = query.with_entities(ScanHistory.scan_type, func.count(ScanHistory.id)).group_by(ScanHistory.scan_type).all()
    since = datetime.now(timezone.utc) - timedelta(days=29)
    daily_rows = (query.filter(ScanHistory.created_at >= since)
                  .with_entities(func.date(ScanHistory.created_at), func.count(ScanHistory.id))
                  .group_by(func.date(ScanHistory.created_at))
                  .order_by(func.date(ScanHistory.created_at)).all())
    return {
        "total_scans": total,
        "verdicts": [{"verdict": str(name), "count": count} for name, count in verdict_rows],
        "scan_types": [{"scan_type": str(name), "count": count} for name, count in type_rows],
        "daily": [{"date": day.isoformat(), "count": count} for day, count in daily_rows],
    }


@router.get("/history/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(ScanHistory).filter(ScanHistory.id == scan_id)
    if user.role != "admin":
        query = query.filter(ScanHistory.user_id == user.id)
    scan = query.first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return serialize_scan(scan)


@router.delete("/history/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(ScanHistory).filter(ScanHistory.id == scan_id)
    if user.role != "admin":
        query = query.filter(ScanHistory.user_id == user.id)
    scan = query.first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    db.delete(scan)
    db.commit()
    return {"success": True, "message": "Scan record deleted successfully", "id": scan_id}
