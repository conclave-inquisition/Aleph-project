"""Core 와 스캐너 서비스가 주고받는 형식 (protocol "1").

양쪽이 이 파일 하나를 같이 쓴다. 모르는 필드는 거부한다(extra="forbid").
스캐너는 검사 결과만 준다. PASS·REVIEW·BLOCK 은 여기에 없다.
코드 원문·비밀값·도구의 원시 출력은 어떤 필드에도 넣지 않는다.
"""
from __future__ import annotations

from enum import Enum
from typing import Annotated, List, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from contracts.models_v1_2_3 import FindingCategory, Severity

PROTOCOL_VERSION = "1"
MAX_FINDINGS = 500
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class Stage(str, Enum):
    STAGE1 = "stage1"  # 비밀값, 파일 종류·확장자 위장
    STAGE2 = "stage2"  # 사보타주 규칙, 시큐어 코딩, 문법, 최적화


# 응답 tools 에 반드시 있어야 하는 도구. 하나라도 없으면 Core 는 실패로 본다.
REQUIRED_TOOLS = {
    Stage.STAGE1: {"gitleaks": "SECRET", "filetype": "MALWARE"},
    Stage.STAGE2: {"semgrep": "SAST", "ruff": "CONFIG"},
}
# TAMPERING 은 Core 의 입구 차단만 만든다. 스캐너가 보내면 거부한다.
ALLOWED_CATEGORIES = {
    FindingCategory.SAST, FindingCategory.SECRET, FindingCategory.MALWARE,
    FindingCategory.MALICIOUS_LOGIC, FindingCategory.CONFIG, FindingCategory.DEPENDENCY,
}

ToolName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
ErrorCode = Annotated[str, Field(pattern=r"^P1_[A-Z0-9_]{1,60}$")]
RelPath = Annotated[str, Field(min_length=1, max_length=400, pattern=r"^[^\x00]+$")]
Text = Annotated[str, Field(pattern=r"^[^\x00]*$")]  # NUL 은 DB 에 저장할 수 없다
Int32 = Annotated[int, Field(ge=-(2**31), le=2**31 - 1)]  # DB INTEGER 범위
Line = Annotated[int, Field(ge=1, le=2**31 - 1)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanRequest(_Strict):
    protocol: Literal["1"] = "1"
    run_id: UUID
    stage: Stage


class ToolRun(_Strict):
    name: ToolName
    version: Optional[Text] = Field(default=None, max_length=32)  # DB VARCHAR(32)
    status: Literal["COMPLETED", "FAILED", "TIMEOUT"]
    exit_code: Optional[Int32] = None
    error_code: Optional[ErrorCode] = None
    duration_ms: int = Field(ge=0)
    findings_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _error_code_matches(self) -> "ToolRun":
        if (self.status == "COMPLETED") != (self.error_code is None):
            raise ValueError("COMPLETED 가 아니면 error_code 가 있어야 하고, COMPLETED 면 없어야 한다")
        return self


class ScannerFinding(_Strict):
    tool: ToolName
    rule_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,120}$")
    category: FindingCategory
    severity: Severity
    title: Text = Field(min_length=1, max_length=200)
    description: Text = Field(max_length=1000)
    remediation: Optional[Text] = Field(default=None, max_length=500)
    path: RelPath
    start_line: Optional[Line] = None
    end_line: Optional[Line] = None
    confidence: Optional[float] = Field(default=None, ge=0, le=1)

    @model_validator(mode="after")
    def _category_allowed(self) -> "ScannerFinding":
        if self.category not in ALLOWED_CATEGORIES:
            raise ValueError("스캐너가 보낼 수 없는 분류")
        return self


class NotAnalyzed(_Strict):
    path: RelPath
    # NOT_CODE 문서·이미지 등 / BINARY 실행 파일 등 / 나머지 둘은 검사했어야 하는데 못 한 것
    reason: Literal["NOT_CODE", "BINARY", "UNSUPPORTED_LANGUAGE", "PARSE_ERROR"]


class ScanResponse(_Strict):
    protocol: Literal["1"] = "1"
    run_id: UUID
    stage: Stage
    tools: List[ToolRun] = Field(min_length=1, max_length=20)
    findings: List[ScannerFinding] = Field(default_factory=list, max_length=MAX_FINDINGS)
    # 상한을 넘어 낮은 심각도부터 버렸으면 True
    truncated: bool = False
    # 작업 폴더의 모든 파일은 analyzed 와 not_analyzed 중 정확히 한 곳에 있어야 한다
    analyzed: List[RelPath] = Field(default_factory=list, max_length=1000)
    not_analyzed: List[NotAnalyzed] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def _consistent(self) -> "ScanResponse":
        names = [t.name for t in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("같은 도구가 두 번 있다")
        if any(f.tool not in names for f in self.findings):
            raise ValueError("tools 에 없는 도구의 탐지")
        paths = self.analyzed + [n.path for n in self.not_analyzed]
        if len(paths) != len(set(paths)):
            raise ValueError("같은 파일이 두 번 있다")
        return self

# END OF protocol.py
