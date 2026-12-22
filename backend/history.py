from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import ScanHistory, User

router = APIRouter(tags=["Scan History"])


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
    total = query.count()
    scans = query.order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "limit": limit, "offset": offset, "records": [serialize_scan(scan) for scan in scans]}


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
