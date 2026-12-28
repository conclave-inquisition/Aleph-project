"""PART 1이 실행되지 않은 검사를 성공으로 보고하지 않는지 확인한다."""

import asyncio
from pathlib import Path
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import CodeGateRequest, ExecutionStatus
from core.app.interfaces import ScanContext, StaticAnalyzer
from modules.p1.analyzer import Analyzer

REQUEST_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "docs"
    / "examples"
    / "code_gate_request.gitea_hook.json"
)


@pytest.mark.parametrize(
    ("workspace_kind", "error_code"),
    [
        ("none", "P1_WORKSPACE_UNAVAILABLE"),
        ("missing", "P1_WORKSPACE_UNAVAILABLE"),
        ("file", "P1_WORKSPACE_UNAVAILABLE"),
        ("directory", "P1_SCANNER_NOT_CONFIGURED"),
    ],
)
def test_part1_reports_scanner_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, workspace_kind: str, error_code: str
) -> None:
    # 로컬 장비에 스캐너 설정이 있더라도 이 테스트는 미설정 상태를 재현한다.
    monkeypatch.delenv("COMMISSAR_P1_SEMGREP_IMAGE", raising=False)
    monkeypatch.delenv("COMMISSAR_P1_GITLEAKS_IMAGE", raising=False)
    # Core가 건네는 폴더가 없거나 사용할 수 없는 경우를 재현한다.
    workspaces = {
        "none": None,
        "missing": tmp_path / "missing",
        "file": tmp_path / "sample.txt",
        "directory": tmp_path,
    }
    (tmp_path / "sample.txt").touch()
    request = CodeGateRequest.model_validate_json(REQUEST_FIXTURE.read_bytes())
    ctx = ScanContext(
        request=request, run_id=uuid4(), workspace=workspaces[workspace_kind]
    )

    analyzer = Analyzer()
    assert isinstance(analyzer, StaticAnalyzer)
    result = asyncio.run(analyzer.analyze(ctx))

    assert {execution.analyzer_name for execution in result.executions} == {
        "semgrep",
        "gitleaks",
    }
    assert not result.findings
    for execution in result.executions:
        assert execution.run_id == ctx.run_id
        assert execution.required
        assert execution.execution_status is ExecutionStatus.FAILED
        assert execution.exit_code is None
        assert execution.error_code == error_code
