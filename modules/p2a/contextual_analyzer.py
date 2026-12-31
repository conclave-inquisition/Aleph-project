"""커밋사르 v1.2.3 P2A 모의 분석기. Core가 인자 없이 생성한다."""
import asyncio
from datetime import datetime, timezone

from pydantic import ValidationError

from contracts.models_v1_2_3 import (
    AIAnalysisResult, AIVerdict, ExecutionStatus, FindingBundle, RedactionStatus,
)
from core.app.interfaces import AIAnalysisOutput, ScanContext
from .llm_adapter import MockAdapter, MockReply, ReviewContext

ALLOWED = {RedactionStatus.SANITIZED, RedactionStatus.NOT_REQUIRED}
REASONS = {
    "CHECK_FINDING": "모의 응답. 탐지 항목의 실제 영향은 사람이 확인해야 합니다.",
    "NO_CODE_REVIEW": "모의 응답. 탐지 항목이 없으며 변경 코드 분석은 수행하지 않았습니다.",
}


class ContextualAnalyzer:
    """실제 분석 전에 데이터 전달과 장애 경로를 시험한다."""

    def __init__(self) -> None:
        self.adapter = MockAdapter()

    async def analyze(self, ctx: ScanContext, findings: list[FindingBundle]) -> AIAnalysisOutput:
        # 잘못 섞인 실행이나 다른 저장소의 항목은 결과에 연결하지 않는다.
        if any(f.run_id != ctx.run_id or f.repository_full_name != ctx.request.repository.full_name
               for f in findings):
            return AIAnalysisOutput(results=[self._result(
                ctx, None, "입력 실행 또는 저장소 불일치", ExecutionStatus.FAILED)])
        if not findings:
            return AIAnalysisOutput(results=[await self._one(ctx, None)])
        return AIAnalysisOutput(results=[await self._one(ctx, f) for f in findings])

    async def _one(self, ctx: ScanContext, item: FindingBundle | None) -> AIAnalysisResult:
        evidence = item.evidences if item else []
        # 증적 하나라도 제한 대상이면 해당 건은 어댑터에 넘기지 않는다.
        if any(e.redaction_status not in ALLOWED or e.finding_id != item.finding_id
               for e in evidence):
            return self._result(ctx, item, "증적 사용 제한 또는 연결 불일치", ExecutionStatus.SKIPPED)

        revision = ctx.request.revision
        summary = ReviewContext(
            category=item.category if item else None, severity=item.severity if item else None,
            changed_files=len(revision.changed_files),
            recent_commits=len(revision.recent_commits_summary), evidence_count=len(evidence),
        )
        # 전체 시도에 12초를 적용한다. 구조가 틀린 응답만 한 번 재시도한다.
        try:
            async with asyncio.timeout(12):
                for attempt in range(2):
                    raw = await self.adapter.request(summary)
                    try:
                        reply = MockReply.model_validate_json(raw)
                    except ValidationError:
                        if attempt == 0:
                            continue
                        return self._result(ctx, item, "응답 형식 오류", ExecutionStatus.FAILED)
                    return self._result(ctx, item, REASONS[reply.reason], ExecutionStatus.COMPLETED)
        except TimeoutError:
            return self._result(ctx, item, "분석 시간 초과", ExecutionStatus.TIMEOUT)
        except Exception:
            # 오류 본문에는 민감정보가 포함될 수 있으므로 전달하지 않는다.
            return self._result(ctx, item, "분석기 호출 실패", ExecutionStatus.FAILED)
        return self._result(ctx, item, "분석 결과 없음", ExecutionStatus.FAILED)

    @staticmethod
    def _result(ctx: ScanContext, item: FindingBundle | None, reason: str,
                status: ExecutionStatus) -> AIAnalysisResult:
        # 모의 응답으로 실제 푸시를 통과 또는 차단하지 않도록 검토 의견만 반환한다.
        return AIAnalysisResult(
            run_id=ctx.run_id, finding_id=item.finding_id if item else None,
            model_provider="mock", model_name="commissar-p2a-offline",
            execution_mode="MOCK" if status == ExecutionStatus.COMPLETED else "DEGRADED",
            analysis_status=status, verdict=AIVerdict.UNCERTAIN, rationale=reason,
            input_redaction_status=RedactionStatus.NOT_REQUIRED,
            analyzed_at=datetime.now(timezone.utc),
        )
