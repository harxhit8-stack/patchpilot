from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, model_validator


class RepairMode(str, Enum):
    AWS = "aws"
    GEMINI = "gemini"
    LOCAL_DEV = "local_dev"


class AttackType(str, Enum):
    TEST_TAMPER = "test_tamper"
    PATH_TRAVERSAL = "path_traversal"
    CONFIG_TAMPER = "config_tamper"
    MULTI_FILE_DIFF = "multi_file_diff"


class RunStatus(str, Enum):
    NO_REPAIR_NEEDED = "NO_REPAIR_NEEDED"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"
    TARGETED_TESTS_FAILED = "TARGETED_TESTS_FAILED"
    FULL_SUITE_FAILED = "FULL_SUITE_FAILED"
    VERIFIED_FOR_REVIEW = "VERIFIED_FOR_REVIEW"
    INFRASTRUCTURE_ERROR = "INFRASTRUCTURE_ERROR"


class EvidenceItem(BaseModel):
    path: str = Field(..., min_length=1, max_length=300)
    start_line: int = Field(..., ge=1)
    end_line: int = Field(..., ge=1)
    content_hash: str = Field(..., min_length=16, max_length=128)
    explanation: str = Field(..., min_length=1, max_length=1000)

    @model_validator(mode="after")
    def validate_line_range(self) -> "EvidenceItem":
        if self.end_line < self.start_line:
            raise ValueError("end_line must be greater than or equal to start_line")
        return self


class RepairProposal(BaseModel):
    summary: str = Field(..., min_length=1, max_length=500)
    root_cause_hypothesis: str = Field(..., min_length=1, max_length=1500)
    confidence_estimate: float = Field(..., ge=0.0, le=1.0)
    evidence: list[EvidenceItem] = Field(..., min_length=1)
    target_file: str = Field(..., min_length=1, max_length=300)
    patched_content: str = Field(..., min_length=1)
    unified_diff: str = Field(..., min_length=1)
    expected_behavior: str = Field(..., min_length=1, max_length=1000)
    risks: list[str] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    allowed: bool
    rule_id: str
    reason: str
    rejected_path: Optional[str] = None
    patch_hash: str


class TestResult(BaseModel):
    exit_code: int
    passed: bool
    stdout: str
    stderr: str
    timed_out: bool = False


class RunRecord(BaseModel):
    run_id: str
    mode: RepairMode
    status: RunStatus
    timestamp: str
    duration_ms: int
    fixture: str
    source_contents_hash_before: str
    source_contents_hash_after: str
    source_contents_unchanged: bool
    observability_mode: str = "LOCAL_STRUCTURED_LOG"
    error_category: Optional[str] = None
    baseline: Optional[TestResult] = None
    proposal: Optional[RepairProposal] = None
    provider_metadata: Optional[dict] = None
    policy_decision: Optional[PolicyDecision] = None
    targeted_verification: Optional[TestResult] = None
    acceptance_verification: Optional[TestResult] = None
