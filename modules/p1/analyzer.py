"""PART 1의 검사 실행과 Core 연결."""

import asyncio
from datetime import UTC, datetime

from contracts.models_v1_2_3 import AnalyzerExecution, ExecutionStatus
from core.app.interfaces import ScanContext, StaticAnalysisResult

from .scanner_runner import SCANNERS, run_scanner


class Analyzer:
    """Core의 검사 문맥을 받아 필수 분석기 실행 기록을 반환한다."""

    async def analyze(self, ctx: ScanContext) -> StaticAnalysisResult:
        workspace = ctx.workspace
        if workspace is not None and workspace.is_dir():
            # Docker 실행 중에도 Core의 비동기 처리가 계속되도록 한다.
            executions = [
                await asyncio.to_thread(run_scanner, ctx.run_id, workspace, scanner)
                for scanner in SCANNERS
            ]
        else:
            now = datetime.now(UTC)
            executions = [
                AnalyzerExecution(
                    run_id=ctx.run_id,
                    analyzer_name=scanner.name,
                    analyzer_category=scanner.category,
                    required=True,
                    execution_status=ExecutionStatus.FAILED,
                    error_code="P1_WORKSPACE_UNAVAILABLE",
                    started_at=now,
                    completed_at=now,
                )
                for scanner in SCANNERS
            ]
        return StaticAnalysisResult(executions=executions)
