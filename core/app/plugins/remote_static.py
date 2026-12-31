"""기본 정적 분석기. 환경변수로 켠다. 기본 스텁은 바꾸지 않는다.

stage1 다음에, 확정 차단이 있거나 필수 도구가 하나라도 끝나지 않았으면 stage2 를 부르지 않는다.
"""
from __future__ import annotations

from datetime import datetime, timezone

from contracts.models_v1_2_3 import AnalyzerExecution, ExecutionStatus
from core.app.hard_block import is_hard_block
from core.app.interfaces import ScanContext, StaticAnalysisResult
from core.app.scanner_client import ScannerClient
from core.scanner.protocol import REQUIRED_TOOLS, Stage


def _skipped(ctx: ScanContext) -> list[AnalyzerExecution]:
    now = datetime.now(timezone.utc)  # noqa: UP017  3.10 에는 datetime.UTC 가 없다
    return [
        AnalyzerExecution(
            run_id=ctx.run_id,
            analyzer_name=name,
            analyzer_category=category,
            required=False,
            execution_status=ExecutionStatus.SKIPPED,
            output_ref=None,
            started_at=now,
            completed_at=now,
        )
        for name, category in REQUIRED_TOOLS[Stage.STAGE2].items()
    ]


def _stop_early(result: StaticAnalysisResult) -> bool:
    if any(is_hard_block(item) for item in result.findings):
        return True
    return any(
        item.required and item.execution_status != ExecutionStatus.COMPLETED for item in result.executions
    )


class RemoteStaticAnalyzer:
    def __init__(self, client: ScannerClient | None = None) -> None:
        self._client = client or ScannerClient()

    async def analyze(self, ctx: ScanContext) -> StaticAnalysisResult:
        first = await self._client.run_stage(ctx, Stage.STAGE1)
        if _stop_early(first):
            return StaticAnalysisResult(
                executions=list(first.executions) + _skipped(ctx),
                findings=list(first.findings),
            )
        second = await self._client.run_stage(ctx, Stage.STAGE2)
        return StaticAnalysisResult(
            executions=list(first.executions) + list(second.executions),
            findings=list(first.findings) + list(second.findings),
        )

# END OF remote_static.py
