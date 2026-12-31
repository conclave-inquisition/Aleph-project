"""P2A 1차 시험 전용. 외부 모델, 네트워크, 키를 사용하지 않는다."""
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict

from contracts.models_v1_2_3 import FindingCategory, Severity


@dataclass(frozen=True)
class ReviewContext:
    """허용 목록에 있는 분류와 개수만 받는다. 코드와 사용자 정보는 받지 않는다."""

    category: FindingCategory | None
    severity: Severity | None
    changed_files: int
    recent_commits: int
    evidence_count: int


class MockReply(BaseModel):
    """모의 응답을 엄격히 검사한다. 임의 문자열을 판단 사유로 저장하지 않는다."""

    model_config = ConfigDict(extra="forbid")
    verdict: Literal["UNCERTAIN"]
    reason: Literal["CHECK_FINDING", "NO_CODE_REVIEW"]


class MockAdapter:
    """사전 작성 응답으로 연결만 시험한다. 실제 안전 판정은 내리지 않는다."""

    async def request(self, summary: ReviewContext) -> str:
        # 스캐너 탐지 유무에 따라 모의 응답을 구분한다.
        if summary.category is None:
            return '{"verdict":"UNCERTAIN","reason":"NO_CODE_REVIEW"}'
        return '{"verdict":"UNCERTAIN","reason":"CHECK_FINDING"}'
