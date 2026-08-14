"""FastAPI REST API + UI for the AutoQA + SecOps Agent system."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from autoqa_secops.models.core import TargetInput
from autoqa_secops.models.enums import TargetType, TaskStatus
from autoqa_secops.orchestrator.orchestrator import Orchestrator

router = APIRouter()

# In-memory session store: session_id -> session dict
_sessions: Dict[str, Dict[str, Any]] = {}
_orchestrator = Orchestrator()

_TARGET_TYPE_MAP = {
    "url": TargetType.URL,
    "repository": TargetType.REPOSITORY,
    "api_docs": TargetType.API_DOCS,
}


# --------------------------------------------------------------------------- #
# Schemas                                                                      #
# --------------------------------------------------------------------------- #

class CreateSessionRequest(BaseModel):
    target: str
    target_type: str = "url"


class SessionResponse(BaseModel):
    session_id: str
    status: str
    target: str = ""
    target_type: str = ""
    finding_count: int = 0


# --------------------------------------------------------------------------- #
# Background runner                                                            #
# --------------------------------------------------------------------------- #

def _run_session(session_id: str, target_input: TargetInput) -> None:
    """Run the full pipeline in a background thread."""
    try:
        _sessions[session_id]["status"] = TaskStatus.RUNNING.value
        session = _orchestrator.create_session(target_input)
        session.session_id = session_id          # keep the API-assigned ID
        session.strategy.session_id = session_id
        report = _orchestrator.execute_strategy(session)

        import json
        _sessions[session_id]["report"] = json.loads(report.serialize())
        _sessions[session_id]["status"] = TaskStatus.COMPLETED.value
        _sessions[session_id]["finding_count"] = report.summary.get("total", 0)
    except Exception as exc:
        _sessions[session_id]["status"] = TaskStatus.FAILED.value
        _sessions[session_id]["error"] = str(exc)


# --------------------------------------------------------------------------- #
# API endpoints                                                                #
# --------------------------------------------------------------------------- #

@router.post("/sessions", response_model=SessionResponse, status_code=201)
def create_session(body: CreateSessionRequest) -> SessionResponse:
    import uuid
    session_id = str(uuid.uuid4())
    ttype = _TARGET_TYPE_MAP.get(body.target_type.lower(), TargetType.URL)
    target_input = TargetInput(target_type=ttype, value=body.target)

    _sessions[session_id] = {
        "session_id": session_id,
        "target": body.target,
        "target_type": body.target_type,
        "status": TaskStatus.PENDING.value,
        "report": None,
        "finding_count": 0,
    }

    # Run pipeline in background so the API returns immediately
    t = threading.Thread(target=_run_session, args=(session_id, target_input), daemon=True)
    t.start()

    return SessionResponse(
        session_id=session_id,
        status=TaskStatus.PENDING.value,
        target=body.target,
        target_type=body.target_type,
    )


@router.get("/sessions", response_model=List[SessionResponse])
def list_sessions() -> List[SessionResponse]:
    return [
        SessionResponse(
            session_id=s["session_id"],
            status=s["status"],
            target=s.get("target", ""),
            target_type=s.get("target_type", ""),
            finding_count=s.get("finding_count", 0),
        )
        for s in _sessions.values()
    ]


@router.get("/sessions/{session_id}", response_model=SessionResponse)
def get_session(session_id: str) -> SessionResponse:
    s = _sessions.get(session_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return SessionResponse(
        session_id=session_id,
        status=s["status"],
        target=s.get("target", ""),
        target_type=s.get("target_type", ""),
        finding_count=s.get("finding_count", 0),
    )


@router.get("/sessions/{session_id}/report")
def get_report(session_id: str) -> Any:
    s = _sessions.get(session_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Session not found")
    if s.get("report") is None:
        raise HTTPException(status_code=404, detail="Report not ready yet")
    return s["report"]


# --------------------------------------------------------------------------- #
# App factory                                                                  #
# --------------------------------------------------------------------------- #

def create_app() -> FastAPI:
    app = FastAPI(title="AutoQA + SecOps Agent")
    app.include_router(router, prefix="/api")

    ui_dir = Path(__file__).resolve().parent / "ui"
    ui_dir.mkdir(exist_ok=True)
    index_file = ui_dir / "index.html"

    @app.get("/", response_class=HTMLResponse)
    def index():
        if not index_file.exists():
            return HTMLResponse("<h1>UI not found</h1><p>Expected: " + str(index_file) + "</p>", status_code=500)
        return HTMLResponse(index_file.read_text(encoding="utf-8"))

    @app.get("/favicon.ico")
    def favicon():
        raise HTTPException(status_code=404)

    return app
