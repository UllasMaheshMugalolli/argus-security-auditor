"""Findings API router for finding decision handling (Stage 8 feedback loop)."""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
import psycopg

from backend.app.database import get_db
from backend.app.repositories.finding_repository import record_finding_decision, get_finding_decisions
from rag.pgvector_store import index_finding_context

router = APIRouter(prefix="/findings", tags=["findings"])


class DecisionRequest(BaseModel):
    decision: str  # confirmed, dismissed, false_positive, accepted_risk, fixed, wont_fix
    reason: Optional[str] = None
    user_id: Optional[int] = None


@router.post("/{finding_id}/decision", status_code=status.HTTP_200_OK)
def submit_finding_decision(
    finding_id: int,
    body: DecisionRequest,
    db: psycopg.Connection = Depends(get_db),
):
    """Record user decision on a finding and index feedback into RAG vector store."""
    try:
        dec = record_finding_decision(
            db,
            finding_id=finding_id,
            user_id=body.user_id,
            decision=body.decision,
            reason=body.reason,
        )

        # Index decision into RAG store for future retrieval context
        with db.cursor() as cur:
            cur.execute(
                """
                SELECT f.file_path, f.message, f.snippet, s.repo_id, ru.rule_id
                FROM findings f
                JOIN scans s ON s.id = f.scan_id
                LEFT JOIN rules ru ON ru.id = f.rule_db_id
                WHERE f.id = %s
                """,
                (finding_id,),
            )
            row = cur.fetchone()
            if row:
                index_finding_context(
                    db,
                    finding_id=finding_id,
                    repo_id=row.get("repo_id", 1),
                    rule_id=row.get("rule_id", "unknown"),
                    message=row.get("message", ""),
                    context_code=row.get("snippet", ""),
                    explanation=body.reason or "",
                    decision=body.decision,
                )

        return {"status": "success", "finding_id": finding_id, "decision": dec}
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=str(val_err))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to record decision: {exc}")


@router.get("/{finding_id}/decisions")
def get_decisions_for_finding(finding_id: int, db: psycopg.Connection = Depends(get_db)):
    """List decision history for a finding."""
    history = get_finding_decisions(db, finding_id)
    return {"finding_id": finding_id, "decisions": history}
