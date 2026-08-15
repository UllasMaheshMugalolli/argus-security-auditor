"""Fixes API router for fix patch retrieval and management."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
import psycopg

from backend.app.database import get_db
from cli.db import get_fix_for_finding, get_scan, list_fixes_for_scan

router = APIRouter(tags=["fix"])


@router.get("/scans/{scan_id}/fixes")
def get_scan_fixes(scan_id: int, db: psycopg.Connection = Depends(get_db)):
    """List all fix patches for findings in a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    rows = list_fixes_for_scan(db, scan_id)
    return {"fixes": rows, "count": len(rows)}


@router.get("/findings/{finding_id}/fix")
def get_finding_fix(finding_id: int, db: psycopg.Connection = Depends(get_db)):
    """Get fix patches for a specific finding."""
    rows = get_fix_for_finding(db, finding_id)
    if not rows:
        raise HTTPException(status_code=404, detail=f"No fix found for finding {finding_id}")
    return {"fixes": rows, "count": len(rows)}
