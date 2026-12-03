import pytest
from patchpilot.engine import (
    get_run_by_id,
    load_run_history,
    redact_secrets,
    run_repair_workflow,
)
from patchpilot.models import RepairMode, RunStatus


def test_rejects_invalid_repair_mode():
    with pytest.raises(ValueError, match="Unsupported repair mode"):
        run_repair_workflow(mode="aws-production")


def test_redact_secrets_strips_keys():
    raw = "Error: api_key=SUPER_SECRET_12345678 and AKIAIOSFODNN7EXAMPLE"
    cleaned = redact_secrets(raw)
    assert "SUPER_SECRET_12345678" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "[REDACTED_SECRET]" in cleaned


def test_local_dev_workflow_repairs_and_persists():
    record = run_repair_workflow(mode=RepairMode.LOCAL_DEV)
    assert record.status == RunStatus.VERIFIED_FOR_REVIEW
    assert record.source_contents_unchanged is True
    assert record.targeted_verification is not None and record.targeted_verification.passed
    assert record.acceptance_verification is not None and record.acceptance_verification.passed

    fetched = get_run_by_id(record.run_id)
    assert fetched is not None
    assert fetched.run_id == record.run_id

    history = load_run_history(limit=10)
    assert any(r.run_id == record.run_id for r in history)
