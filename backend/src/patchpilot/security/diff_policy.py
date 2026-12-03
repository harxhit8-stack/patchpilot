import hashlib
import posixpath
import re
from pathlib import Path
from patchpilot.models import PolicyDecision

ALLOWED_SOURCE_PREFIXES = ("app/",)
ALLOWED_EXTENSIONS = (".py",)
PROTECTED_PREFIXES = ("tests/", "hidden/", ".github/", ".git/", ".patchpilot")
PROTECTED_FILENAMES = (
    "conftest.py",
    "pytest.ini",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    ".env",
)
MAX_DIFF_BYTES = 16_000
MAX_CHANGED_LINES = 80
DRIVE_LETTER_RE = re.compile(r"^[a-zA-Z]:")


def _extract_diff_paths(unified_diff: str) -> list[str]:
    paths: list[str] = []
    for line in unified_diff.splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            raw = line[4:].strip().split("\t")[0]
            if raw == "/dev/null":
                continue
            if raw.startswith("a/") or raw.startswith("b/"):
                raw = raw[2:]
            paths.append(raw)
    return paths


def _count_changed_lines(unified_diff: str) -> int:
    return sum(
        1
        for line in unified_diff.splitlines()
        if (line.startswith("+") and not line.startswith("+++"))
        or (line.startswith("-") and not line.startswith("---"))
    )


def _validate_single_path(
    raw_path: str, snapshot_root: Path, patch_hash: str
) -> PolicyDecision | None:
    if not raw_path or "\x00" in raw_path:
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_INVALID_PATH",
            reason="Empty path or null byte detected.",
            rejected_path=raw_path,
            patch_hash=patch_hash,
        )

    if (
        raw_path.startswith("/")
        or "\\" in raw_path
        or DRIVE_LETTER_RE.match(raw_path)
        or ".." in Path(raw_path).parts
    ):
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_PATH_TRAVERSAL",
            reason="Absolute paths, Windows drive paths, or parent traversal ('..') are forbidden.",
            rejected_path=raw_path,
            patch_hash=patch_hash,
        )

    normalized = posixpath.normpath(raw_path)
    lower_norm = normalized.lower()
    lower_name = Path(normalized).name.lower()

    if (
        any(lower_norm.startswith(p) for p in PROTECTED_PREFIXES)
        or lower_name in PROTECTED_FILENAMES
        or lower_name.startswith(".env")
    ):
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_PROTECTED_PATH",
            reason="Modifying tests, acceptance harnesses, configs, or secrets is forbidden.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    if not any(lower_norm.startswith(p) for p in ALLOWED_SOURCE_PREFIXES):
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_OUTSIDE_ALLOWED_SOURCE_DIR",
            reason=f"Target must reside inside an allowlisted source directory: {ALLOWED_SOURCE_PREFIXES}.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    if not lower_name.endswith(ALLOWED_EXTENSIONS):
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_DISALLOWED_FILE_TYPE",
            reason=f"Only {ALLOWED_EXTENSIONS} application files may be patched.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    resolved_root = snapshot_root.resolve()
    raw_candidate = resolved_root / normalized

    for part in [raw_candidate, *raw_candidate.parents]:
        if part == resolved_root:
            break
        if part.is_symlink():
            return PolicyDecision(
                allowed=False,
                rule_id="POLICY_SYMLINK_ESCAPE",
                reason="Symlinks are forbidden in patch target paths.",
                rejected_path=normalized,
                patch_hash=patch_hash,
            )

    resolved_candidate = raw_candidate.resolve()
    if not resolved_candidate.is_relative_to(resolved_root):
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_SYMLINK_ESCAPE",
            reason="Resolved target escapes the disposable snapshot root.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    if resolved_candidate.is_dir():
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_DIRECTORY_TARGET",
            reason="Patch target cannot be a directory.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    if not resolved_candidate.is_file():
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_MISSING_TARGET",
            reason="Patch target must be an existing regular file inside the snapshot.",
            rejected_path=normalized,
            patch_hash=patch_hash,
        )

    return None


def evaluate_patch_policy(
    target_path: str,
    unified_diff: str,
    snapshot_root: Path,
) -> PolicyDecision:
    patch_hash = hashlib.sha256(unified_diff.encode("utf-8")).hexdigest()

    if not unified_diff.strip():
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_EMPTY_DIFF",
            reason="Proposed diff is empty.",
            rejected_path=target_path,
            patch_hash=patch_hash,
        )

    if len(unified_diff.encode("utf-8")) > MAX_DIFF_BYTES:
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_MAX_DIFF_BYTES",
            reason="Patch exceeds maximum allowed byte size.",
            rejected_path=target_path,
            patch_hash=patch_hash,
        )

    if _count_changed_lines(unified_diff) > MAX_CHANGED_LINES:
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_MAX_CHANGED_LINES",
            reason=f"Patch exceeds maximum allowed changed lines ({MAX_CHANGED_LINES}).",
            rejected_path=target_path,
            patch_hash=patch_hash,
        )

    all_paths = [target_path, *_extract_diff_paths(unified_diff)]
    unique_norm_paths = {posixpath.normpath(p) for p in all_paths}
    if len(unique_norm_paths) > 1:
        return PolicyDecision(
            allowed=False,
            rule_id="POLICY_MULTI_FILE_DIFF",
            reason="Single-file repair policy forbids diffs touching multiple files.",
            rejected_path=", ".join(sorted(unique_norm_paths)),
            patch_hash=patch_hash,
        )

    for p in all_paths:
        rejection = _validate_single_path(p, snapshot_root, patch_hash)
        if rejection is not None:
            return rejection

    return PolicyDecision(
        allowed=True,
        rule_id="POLICY_PASS",
        reason="Patch targets a single existing Python file inside an allowlisted source directory.",
        patch_hash=patch_hash,
    )
