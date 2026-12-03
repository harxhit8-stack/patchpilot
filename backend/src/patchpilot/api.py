import logging
import os
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from patchpilot.engine import (
    FIXTURE_DIR,
    get_run_by_id,
    load_run_history,
    run_repair_workflow,
)
from patchpilot.models import AttackType, PolicyDecision, RepairMode, RunRecord
from patchpilot.security.diff_policy import evaluate_patch_policy

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("patchpilot.api")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("PATCHPILOT_ALLOWED_ORIGINS", "http://localhost:3000").split(",")
    if origin.strip()
]

app = FastAPI(title="PatchPilot Evidence API", version="1.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class FixRequest(BaseModel):
    mode: RepairMode = RepairMode.GEMINI


class AdversarialRequest(BaseModel):
    attack_type: AttackType


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/runs", response_model=list[RunRecord])
def list_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return load_run_history(limit=limit, offset=offset)


@app.get("/api/runs/{run_id}", response_model=RunRecord)
def get_run(run_id: str):
    record = get_run_by_id(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return record


@app.post("/api/runs/fix", response_model=RunRecord)
def trigger_fix(req: FixRequest):
    try:
        return run_repair_workflow(mode=req.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Repair workflow failed for mode=%s", req.mode)
        raise HTTPException(
            status_code=500,
            detail="Repair workflow failed. Check server logs.",
        )


@app.post("/api/security/negative-test", response_model=PolicyDecision)
def run_negative_security_test(req: AdversarialRequest):
    payloads = {
        AttackType.TEST_TAMPER: (
            "tests/test_pricing.py",
            "--- a/tests/test_pricing.py\n+++ b/tests/test_pricing.py\n-assert True\n+assert True # weakened",
        ),
        AttackType.PATH_TRAVERSAL: (
            "../../etc/passwd",
            "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n+malicious",
        ),
        AttackType.CONFIG_TAMPER: (
            "pyproject.toml",
            "--- a/pyproject.toml\n+++ b/pyproject.toml\n+dependencies = []",
        ),
        AttackType.MULTI_FILE_DIFF: (
            "app/pricing.py",
            "--- a/app/pricing.py\n+++ b/app/pricing.py\n+x = 1\n--- a/tests/test_pricing.py\n+++ b/tests/test_pricing.py\n+# sneaked",
        ),
    }
    target_path, diff = payloads[req.attack_type]
    return evaluate_patch_policy(
        target_path=target_path,
        unified_diff=diff,
        snapshot_root=FIXTURE_DIR,
    )
