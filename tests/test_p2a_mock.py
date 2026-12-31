"""Core의 기존 판정 엔진까지 연결한다. 네트워크 및 데이터베이스가 필요 없다."""
import asyncio
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import (
    AIVerdict, CodeGateRequest, Decision, ExecutionStatus, FindingBundle,
    FindingCategory, FindingEvidence, RedactionStatus, Severity,
)
from core.app.interfaces import AIAnalyzer, ScanContext
from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from core.app.plugins.static_stub import StubStaticAnalyzer
from modules.p2a.contextual_analyzer import ContextualAnalyzer
from modules.p2a.llm_adapter import ReviewContext


@pytest.fixture
def case(monkeypatch):
    # 팀 예제 요청을 읽고 실제 코드가 없는 탐지 1건을 구성한다.
    monkeypatch.setenv("STUB_ANALYZER_RESULT", "COMPLETED")
    sample = Path(__file__).resolve().parents[1] / "docs/examples/code_gate_request.gitea_hook.json"
    req = CodeGateRequest.model_validate_json(sample.read_bytes())
    ctx = ScanContext(request=req, run_id=uuid4())
    item = FindingBundle(
        run_id=ctx.run_id, repository_full_name=req.repository.full_name,
        fingerprint="sample", rule_id="sample.check", analyzer_name="sample",
        category=FindingCategory.SAST, severity=Severity.LOW,
        title="연결 시험", description="모의 탐지", observed_at=datetime.now(timezone.utc),
    )
    return ctx, item, ContextualAnalyzer()


def evaluate(ctx, findings, analyzer):
    # 실제 Core와 같은 호출 순서로 각 모듈의 입출력을 검증한다.
    async def pipeline():
        static = await StubStaticAnalyzer().analyze(ctx)
        result = await analyzer.analyze(ctx, findings)
        decision = await RuleBasedDecisionEngine().decide(
            ctx, findings + result.new_findings, static.executions, result.results)
        assert not result.new_findings
        return result.results[0], decision.decision
    return asyncio.run(pipeline())


def test_mock(case):
    ctx, item, analyzer = case
    assert isinstance(analyzer, AIAnalyzer)
    row, decision = evaluate(ctx, [item], analyzer)
    assert row.run_id == ctx.run_id and row.finding_id == item.finding_id
    assert row.execution_mode == "MOCK" and row.verdict == AIVerdict.UNCERTAIN
    assert decision == Decision.REVIEW
    print("MOCK -> UNCERTAIN -> REVIEW")


def test_empty(case):
    ctx, _, analyzer = case
    row, decision = evaluate(ctx, [], analyzer)
    assert row.finding_id is None and decision == Decision.REVIEW


@pytest.mark.parametrize("error,status", [
    (TimeoutError, ExecutionStatus.TIMEOUT), (RuntimeError, ExecutionStatus.FAILED),
])
def test_outage(case, error, status, caplog, capsys):
    ctx, item, analyzer = case
    marker = str(uuid4())
    analyzer.adapter.request = AsyncMock(side_effect=error(marker))
    row, decision = evaluate(ctx, [item], analyzer)
    assert row.execution_mode == "DEGRADED" and row.analysis_status == status
    assert decision == Decision.REVIEW
    assert marker not in row.model_dump_json() + caplog.text + str(capsys.readouterr())
    print(status.value, "-> DEGRADED -> REVIEW")


@pytest.mark.parametrize("state", [RedactionStatus.RESTRICTED, RedactionStatus.REDACTION_FAILED])
def test_no_restricted_input(case, state):
    ctx, item, analyzer = case
    item.evidences.append(FindingEvidence(
        finding_id=item.finding_id, evidence_type="sample", redaction_status=state,
        created_at=datetime.now(timezone.utc)))
    analyzer.adapter.request = AsyncMock()
    row, decision = evaluate(ctx, [item], analyzer)
    analyzer.adapter.request.assert_not_awaited()
    assert row.analysis_status == ExecutionStatus.SKIPPED and decision == Decision.REVIEW


def test_only_summary(case):
    ctx, item, analyzer = case
    marker = str(uuid4())
    item.description = marker
    ctx.request.revision.recent_commits_summary = [{"message": marker}]
    analyzer.adapter.request = AsyncMock(wraps=analyzer.adapter.request)
    row, _ = evaluate(ctx, [item], analyzer)
    sent = analyzer.adapter.request.await_args.args[0]
    assert sent == ReviewContext(item.category, item.severity, len(ctx.request.revision.changed_files), 1, 0)
    assert marker not in str(sent) + row.model_dump_json()


def test_invalid_response(case):
    ctx, item, analyzer = case
    analyzer.adapter.request = AsyncMock(return_value='{"verdict":"PASS"}')
    row, decision = evaluate(ctx, [item], analyzer)
    assert analyzer.adapter.request.await_count == 2
    assert row.execution_mode == "DEGRADED" and decision == Decision.REVIEW


def test_wrong_run(case):
    ctx, item, analyzer = case
    item.run_id = uuid4()
    analyzer.adapter.request = AsyncMock()
    row = asyncio.run(analyzer.analyze(ctx, [item])).results[0]
    analyzer.adapter.request.assert_not_awaited()
    assert row.finding_id is None and row.execution_mode == "DEGRADED"


def test_block_precedes_outage(case):
    ctx, item, analyzer = case
    item.severity = Severity.HIGH
    analyzer.adapter.request = AsyncMock(side_effect=TimeoutError())
    _, decision = evaluate(ctx, [item], analyzer)
    assert decision == Decision.BLOCK
