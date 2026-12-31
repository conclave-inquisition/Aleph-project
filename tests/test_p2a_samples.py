"""합성 P1 결과를 팀 계약 모델, 모의 P2A, 기본 판정 엔진에 차례로 넣는다."""
import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from contracts.models_v1_2_3 import AIVerdict, CodeGateRequest, RedactionStatus
from core.app.interfaces import ScanContext, StaticAnalysisResult
from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from modules.p2a.contextual_analyzer import ContextualAnalyzer

FOLDER = Path(__file__).parent / "fixtures" / "commissar_p2a"
REQUEST = Path(__file__).resolve().parents[1] / "docs/examples/code_gate_request.gitea_hook.json"
CASES = json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))


def load_sample(filename: str) -> tuple[ScanContext, StaticAnalysisResult]:
    """팀 예제 요청을 읽고, 파일 안의 실행 번호로 시험용 Core 문맥을 만든다."""
    path = FOLDER / filename
    assert path.parent == FOLDER and path.suffix == ".json"
    clean = json.loads(path.read_bytes())
    assert set(clean) == {"executions", "findings"}
    static = StaticAnalysisResult.model_validate(clean)
    req = CodeGateRequest.model_validate_json(REQUEST.read_bytes())
    assert len(static.executions) == 2
    ctx = ScanContext(request=req, run_id=static.executions[0].run_id)
    names = {e.analyzer_name for e in static.executions}
    assert names == {"semgrep", "gitleaks"}
    for e in static.executions:
        assert e.run_id == ctx.run_id and e.required
        assert e.findings_count == sum(f.analyzer_name == e.analyzer_name for f in static.findings)
    assert len({f.finding_id for f in static.findings}) == len(static.findings)
    for f in static.findings:
        assert f.run_id == ctx.run_id and f.repository_full_name == req.repository.full_name
        assert f.analyzer_name in names and f.file_path in req.revision.changed_files
        if f.credential_detail:
            assert f.credential_detail.finding_id == f.finding_id
        for ev in f.evidences:
            assert ev.finding_id == f.finding_id and ev.occurrence_id == f.occurrence_id
            if ev.redaction_status in (RedactionStatus.REDACTION_FAILED, RedactionStatus.RESTRICTED):
                assert ev.sanitized_content is None
    return ctx, static


async def replay(filename: str) -> dict:
    """두 판정의 차이를 보여 주기 위해 같은 입력에 대해 의견을 넣기 전후를 비교한다."""
    ctx, static = load_sample(filename)
    engine = RuleBasedDecisionEngine()
    # 비교 전용 호출이다. 실제 경로에서는 분석 오류를 빈 목록으로 대체하지 않는다.
    baseline = await engine.decide(ctx, static.findings, static.executions, [])
    analyzer = ContextualAnalyzer()
    analyzer.adapter.request = AsyncMock(wraps=analyzer.adapter.request)
    ai = await analyzer.analyze(ctx, static.findings)
    assert not ai.new_findings
    assert [a.finding_id for a in ai.results] == ([f.finding_id for f in static.findings] or [None])
    assert all(a.run_id == ctx.run_id and a.verdict == AIVerdict.UNCERTAIN for a in ai.results)
    expected_calls = sum(all(e.redaction_status in (RedactionStatus.SANITIZED, RedactionStatus.NOT_REQUIRED)
                             for e in f.evidences) for f in static.findings)
    assert analyzer.adapter.request.await_count == (expected_calls if static.findings else 1)
    result = await engine.decide(ctx, static.findings + ai.new_findings, static.executions, ai.results)
    assert set(result.blocking_finding_ids) <= {f.finding_id for f in static.findings}
    return {
        "file": filename, "run_id": str(ctx.run_id),
        "findings": len(static.findings), "adapter_calls": analyzer.adapter.request.await_count,
        "without_ai": baseline.decision.value,
        "modes": [a.execution_mode for a in ai.results],
        "analysis": ai.model_dump(mode="json"),
        "decision": result.decision.value, "reasons": result.reasons,
    }


@pytest.mark.parametrize("case", CASES, ids=[c["file"] for c in CASES])
def test_p2a_sample(case: dict) -> None:
    """한 사례라도 기대와 다르면 해당 파일 이름을 표시한다."""
    row = asyncio.run(replay(case["file"]))
    assert row["decision"] == case["expected_decision"]
    assert set(row["modes"]) == {case["expected_mode"]}
    assert row["without_ai"] == case["expected_without_ai"]
    print(row["file"], row["modes"][0], "->", row["decision"])
