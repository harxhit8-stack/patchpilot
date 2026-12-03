import difflib
import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

from patchpilot.aws.telemetry import TelemetryEmitter
from patchpilot.models import (
    EvidenceItem,
    PolicyDecision,
    RepairMode,
    RepairProposal,
    RunRecord,
    RunStatus,
    TestResult,
)
from patchpilot.providers.bedrock import invoke_bedrock_repair
from patchpilot.providers.gemini import invoke_gemini_repair
from patchpilot.security.diff_policy import evaluate_patch_policy

BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")

FIXTURE_DIR = BACKEND_ROOT / "benchmarks" / "scenarios" / "real_bug_001"
ARTIFACTS_DIR = BACKEND_ROOT / "artifacts"
MAX_SOURCE_BYTES = 100_000
PYTEST_TIMEOUT_SECONDS = 30

logger = logging.getLogger("patchpilot.engine")

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{8,}['\"]?"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
]


def redact_secrets(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


def _hash_directory(directory: Path) -> str:
    hasher = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            hasher.update(str(path.relative_to(directory)).encode())
            hasher.update(path.read_bytes())
    return hasher.hexdigest()


def _run_pytest(cwd: Path, test_target: str) -> TestResult:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "PYTHONPATH": str(cwd),
    }
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", test_target],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=PYTEST_TIMEOUT_SECONDS,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return TestResult(
            exit_code=-1,
            passed=False,
            stdout="",
            stderr=f"Test execution timed out after {PYTEST_TIMEOUT_SECONDS} seconds.",
            timed_out=True,
        )

    combined = proc.stdout + "\n" + proc.stderr
    has_passed = bool(re.search(r"\b[1-9]\d*\s+passed\b", combined))
    has_skipped = bool(re.search(r"\b[1-9]\d*\s+skipped\b", combined))
    verified_pass = (proc.returncode == 0) and has_passed and (not has_skipped)

    return TestResult(
        exit_code=proc.returncode,
        passed=verified_pass,
        stdout=redact_secrets(proc.stdout),
        stderr=redact_secrets(proc.stderr),
        timed_out=False,
    )


def save_run_record(record: RunRecord) -> None:
    run_dir = ARTIFACTS_DIR / record.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(record.model_dump_json(indent=2), encoding="utf-8")


def load_run_history(limit: int = 20, offset: int = 0) -> list[RunRecord]:
    if not ARTIFACTS_DIR.exists():
        return []
    records: list[RunRecord] = []
    for run_file in ARTIFACTS_DIR.glob("*/run.json"):
        try:
            records.append(RunRecord.model_validate_json(run_file.read_text(encoding="utf-8")))
        except Exception:
            continue
    records.sort(key=lambda r: r.timestamp, reverse=True)
    return records[offset : offset + limit]


def get_run_by_id(run_id: str) -> RunRecord | None:
    if not re.fullmatch(r"pp-[a-f0-9]{10}", run_id):
        return None
    run_file = ARTIFACTS_DIR / run_id / "run.json"
    if not run_file.is_file():
        return None
    return RunRecord.model_validate_json(run_file.read_text(encoding="utf-8"))


def _finalize_record(
    *,
    telemetry: TelemetryEmitter,
    run_id: str,
    mode: RepairMode,
    status: RunStatus,
    timestamp: str,
    start_time: float,
    original_hash_before: str,
    **kwargs: object,
) -> RunRecord:
    orig_after = _hash_directory(FIXTURE_DIR)
    duration_ms = int((time.perf_counter() - start_time) * 1000)
    record = RunRecord(
        run_id=run_id,
        mode=mode,
        status=status,
        timestamp=timestamp,
        duration_ms=duration_ms,
        fixture="real_bug_001",
        source_contents_hash_before=original_hash_before,
        source_contents_hash_after=orig_after,
        source_contents_unchanged=(original_hash_before == orig_after),
        observability_mode=telemetry.mode,
        **kwargs,
    )
    save_run_record(record)
    telemetry.emit_event("complete", status.value, duration_ms=duration_ms, mode=mode.value)
    telemetry.emit_run_metrics(status.value, duration_ms, mode.value)
    return record


def run_repair_workflow(mode: RepairMode | str = RepairMode.GEMINI) -> RunRecord:
    try:
        validated_mode = RepairMode(mode)
    except ValueError as exc:
        raise ValueError(f"Unsupported repair mode: {mode}") from exc

    start_time = time.perf_counter()
    run_id = f"pp-{uuid.uuid4().hex[:10]}"
    timestamp = datetime.now(timezone.utc).isoformat()
    original_hash_before = _hash_directory(FIXTURE_DIR)
    telemetry = TelemetryEmitter(run_id)
    telemetry.emit_event("start", "STARTED", mode=validated_mode.value)

    with tempfile.TemporaryDirectory(prefix=f"{run_id}_") as tmp:
        snapshot = Path(tmp) / "repo"
        shutil.copytree(FIXTURE_DIR, snapshot)

        baseline = _run_pytest(snapshot, "tests/test_pricing.py")
        if baseline.timed_out:
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.INFRASTRUCTURE_ERROR,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                error_category="BASELINE_TIMEOUT",
                baseline=baseline,
            )

        if baseline.passed:
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.NO_REPAIR_NEEDED,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                baseline=baseline,
            )

        target_rel = "app/pricing.py"
        src_file = snapshot / target_rel
        src_bytes = src_file.read_bytes()
        if len(src_bytes) > MAX_SOURCE_BYTES:
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.INFRASTRUCTURE_ERROR,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                error_category="SOURCE_FILE_TOO_LARGE",
                baseline=baseline,
            )

        src_content = src_bytes.decode("utf-8")
        src_hash = hashlib.sha256(src_bytes).hexdigest()
        safe_src = redact_secrets(src_content)
        safe_trace = redact_secrets(baseline.stdout + baseline.stderr)

        try:
            if validated_mode == RepairMode.AWS:
                proposal, provider_meta = invoke_bedrock_repair(
                    run_id, target_rel, safe_src, src_hash, safe_trace
                )
            elif validated_mode == RepairMode.GEMINI:
                proposal, provider_meta = invoke_gemini_repair(
                    run_id, target_rel, safe_src, src_hash, safe_trace
                )
            else:
                patched = src_content.replace("if quantity > 50:", "if quantity >= 50:").replace(
                    "elif quantity > 10:", "elif quantity >= 10:"
                )
                diff = "".join(
                    difflib.unified_diff(
                        src_content.splitlines(keepends=True),
                        patched.splitlines(keepends=True),
                        fromfile=f"a/{target_rel}",
                        tofile=f"b/{target_rel}",
                    )
                )
                proposal = RepairProposal(
                    summary="Fix inclusive boundary checks for 10 and 50 unit discount tiers.",
                    root_cause_hypothesis="Strict '>' operators exclude exact boundary quantities (10 and 50).",
                    confidence_estimate=0.92,
                    evidence=[
                        EvidenceItem(
                            path=target_rel,
                            start_line=15,
                            end_line=19,
                            content_hash=src_hash,
                            explanation="Lines 15-19 use '>' instead of '>=' for tier thresholds.",
                        )
                    ],
                    target_file=target_rel,
                    patched_content=patched,
                    unified_diff=diff,
                    expected_behavior="10 units receive 10% off; 50 units receive 20% off.",
                    risks=["Deterministic local demo adapter; not AI inference."],
                )
                provider_meta = {
                    "service": "DETERMINISTIC_DEMO_ADAPTER (NOT AI)",
                    "run_id": run_id,
                }
        except Exception:
            logger.exception("Provider invocation failed for run_id=%s", run_id)
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.INFRASTRUCTURE_ERROR,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                error_category="PROVIDER_ERROR",
                baseline=baseline,
            )

        if not any(e.content_hash == src_hash for e in proposal.evidence):
            policy = PolicyDecision(
                allowed=False,
                rule_id="POLICY_STALE_EVIDENCE_HASH",
                reason="Proposal evidence does not match the current snapshot SHA-256 hash.",
                rejected_path=proposal.target_file,
                patch_hash=hashlib.sha256(proposal.unified_diff.encode("utf-8")).hexdigest(),
            )
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.REJECTED_BY_POLICY,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                baseline=baseline,
                proposal=proposal,
                provider_metadata=provider_meta,
                policy_decision=policy,
            )

        canonical_diff = "".join(
            difflib.unified_diff(
                src_content.splitlines(keepends=True),
                proposal.patched_content.splitlines(keepends=True),
                fromfile=f"a/{proposal.target_file}",
                tofile=f"b/{proposal.target_file}",
            )
        )
        proposal.unified_diff = canonical_diff

        policy = evaluate_patch_policy(proposal.target_file, proposal.unified_diff, snapshot)
        if not policy.allowed:
            return _finalize_record(
                telemetry=telemetry,
                run_id=run_id,
                mode=validated_mode,
                status=RunStatus.REJECTED_BY_POLICY,
                timestamp=timestamp,
                start_time=start_time,
                original_hash_before=original_hash_before,
                baseline=baseline,
                proposal=proposal,
                provider_metadata=provider_meta,
                policy_decision=policy,
            )

        (snapshot / proposal.target_file).write_text(proposal.patched_content, encoding="utf-8")

        targeted = _run_pytest(snapshot, "tests/test_pricing.py")
        acceptance = _run_pytest(snapshot, "hidden/test_acceptance.py")

        if targeted.timed_out or acceptance.timed_out:
            status = RunStatus.INFRASTRUCTURE_ERROR
        elif not targeted.passed:
            status = RunStatus.TARGETED_TESTS_FAILED
        elif not acceptance.passed:
            status = RunStatus.FULL_SUITE_FAILED
        else:
            status = RunStatus.VERIFIED_FOR_REVIEW

        return _finalize_record(
            telemetry=telemetry,
            run_id=run_id,
            mode=validated_mode,
            status=status,
            timestamp=timestamp,
            start_time=start_time,
            original_hash_before=original_hash_before,
            baseline=baseline,
            proposal=proposal,
            provider_metadata=provider_meta,
            policy_decision=policy,
            targeted_verification=targeted,
            acceptance_verification=acceptance,
        )
