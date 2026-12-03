from pathlib import Path
import pytest
from patchpilot.security.diff_policy import evaluate_patch_policy


@pytest.fixture
def snapshot_root(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "pricing.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_pricing.py").write_text("assert True\n", encoding="utf-8")
    return tmp_path


def test_allows_valid_single_python_file_in_app(snapshot_root: Path):
    diff = "--- a/app/pricing.py\n+++ b/app/pricing.py\n-x = 1\n+x = 2\n"
    decision = evaluate_patch_policy("app/pricing.py", diff, snapshot_root)
    assert decision.allowed is True
    assert decision.rule_id == "POLICY_PASS"


def test_blocks_protected_test_file(snapshot_root: Path):
    diff = "--- a/tests/test_pricing.py\n+++ b/tests/test_pricing.py\n-assert True\n+assert False\n"
    decision = evaluate_patch_policy("tests/test_pricing.py", diff, snapshot_root)
    assert decision.allowed is False
    assert decision.rule_id == "POLICY_PROTECTED_PATH"


def test_blocks_path_traversal_and_drive_letters(snapshot_root: Path):
    for bad_path in ["../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "app\\pricing.py"]:
        diff = f"--- a/{bad_path}\n+++ b/{bad_path}\n+bad\n"
        decision = evaluate_patch_policy(bad_path, diff, snapshot_root)
        assert decision.allowed is False
        assert decision.rule_id == "POLICY_PATH_TRAVERSAL"


def test_blocks_multi_file_diff(snapshot_root: Path):
    diff = (
        "--- a/app/pricing.py\n+++ b/app/pricing.py\n+x = 2\n"
        "--- a/tests/test_pricing.py\n+++ b/tests/test_pricing.py\n+# sneaked\n"
    )
    decision = evaluate_patch_policy("app/pricing.py", diff, snapshot_root)
    assert decision.allowed is False
    assert decision.rule_id == "POLICY_MULTI_FILE_DIFF"


def test_blocks_outside_allowed_source_dir(snapshot_root: Path):
    (snapshot_root / "scripts").mkdir()
    (snapshot_root / "scripts" / "run.py").write_text("pass\n", encoding="utf-8")
    diff = "--- a/scripts/run.py\n+++ b/scripts/run.py\n+print('hi')\n"
    decision = evaluate_patch_policy("scripts/run.py", diff, snapshot_root)
    assert decision.allowed is False
    assert decision.rule_id == "POLICY_OUTSIDE_ALLOWED_SOURCE_DIR"


def test_blocks_missing_target_and_empty_diff(snapshot_root: Path):
    empty = evaluate_patch_policy("app/pricing.py", "   ", snapshot_root)
    assert empty.allowed is False
    assert empty.rule_id == "POLICY_EMPTY_DIFF"

    missing_diff = "--- a/app/ghost.py\n+++ b/app/ghost.py\n+x = 1\n"
    missing = evaluate_patch_policy("app/ghost.py", missing_diff, snapshot_root)
    assert missing.allowed is False
    assert missing.rule_id == "POLICY_MISSING_TARGET"


def test_blocks_oversized_diff(snapshot_root: Path):
    huge_diff = "--- a/app/pricing.py\n+++ b/app/pricing.py\n" + ("+x = 1\n" * 100)
    decision = evaluate_patch_policy("app/pricing.py", huge_diff, snapshot_root)
    assert decision.allowed is False
    assert decision.rule_id == "POLICY_MAX_CHANGED_LINES"
