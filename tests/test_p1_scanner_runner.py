"""Docker 실행기와 결과 분기를 외부 스캐너 없이 검증한다."""

import asyncio
import subprocess
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import CodeGateRequest, ExecutionStatus
from core.app.interfaces import ScanContext
from modules.p1 import scanner_runner
from modules.p1.analyzer import Analyzer


@pytest.fixture
def context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScanContext:
    # 검사 폴더와 운영자가 제공하는 규칙 경로를 따로 준비한다.
    workspace = tmp_path / "source"
    workspace.mkdir()
    for scanner in scanner_runner.SCANNERS:
        rules = tmp_path / f"{scanner.name}.rules"
        rules.touch()
        monkeypatch.setenv(f"{scanner.env_prefix}_IMAGE", f"local/{scanner.name}:test")
        monkeypatch.setenv(f"{scanner.env_prefix}_RULES", str(rules))
    sample = (
        Path(__file__).resolve().parents[1]
        / "docs/examples/code_gate_request.gitea_hook.json"
    )
    request = CodeGateRequest.model_validate_json(sample.read_bytes())
    return ScanContext(request=request, run_id=uuid4(), workspace=workspace)


@pytest.mark.parametrize(
    ("codes", "statuses", "errors"),
    [
        ((0, 0), ("COMPLETED", "COMPLETED"), (None, None)),
        ((1, 23), ("FAILED", "FAILED"), ("P1_FINDINGS_REQUIRE_NORMALIZATION",) * 2),
        ((125, 1), ("FAILED", "FAILED"), ("P1_SCANNER_EXIT_ERROR",) * 2),
    ],
)
def test_analyzer_runs_both_scanners(
    context: ScanContext,
    monkeypatch: pytest.MonkeyPatch,
    codes: tuple[int, int],
    statuses: tuple[str, str],
    errors: tuple[str | None, str | None],
) -> None:
    launch = Mock(side_effect=[subprocess.CompletedProcess("docker", code) for code in codes])
    monkeypatch.setattr(scanner_runner.subprocess, "run", launch)

    result = asyncio.run(Analyzer().analyze(context))

    assert tuple(item.analyzer_name for item in result.executions) == ("semgrep", "gitleaks")
    assert tuple(item.execution_status.value for item in result.executions) == statuses
    assert tuple(item.error_code for item in result.executions) == errors
    assert tuple(item.exit_code for item in result.executions) == codes
    assert all(item.run_id == context.run_id and item.required for item in result.executions)
    assert result.findings == []
    for call in launch.call_args_list:
        (command,) = call.args
        assert call.kwargs["timeout"] == 15
        assert call.kwargs["stdout"] == call.kwargs["stderr"] == subprocess.DEVNULL
        assert {
            "--network=none", "--read-only", "--pull=never", "--cap-drop=ALL",
            "--log-driver=none", "--memory=512m", "--cpus=1", "--pids-limit=256",
        }.issubset(command)
        mounts = [command[i + 1] for i, arg in enumerate(command) if arg == "--mount"]
        assert len(mounts) == 2 and all(arg.endswith(",readonly") for arg in mounts)
    assert "--error" in launch.call_args_list[0].args[0]
    assert "--redact=100" in launch.call_args_list[1].args[0]


def test_timeout_removes_only_its_container(
    context: ScanContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch = Mock(
        side_effect=[
            subprocess.TimeoutExpired("docker", 15),
            subprocess.CompletedProcess("docker", 0),
            subprocess.CompletedProcess("docker", 0),
        ]
    )
    monkeypatch.setattr(scanner_runner.subprocess, "run", launch)

    semgrep, gitleaks = asyncio.run(Analyzer().analyze(context)).executions

    assert semgrep.execution_status is ExecutionStatus.TIMEOUT
    assert semgrep.exit_code is None
    assert semgrep.error_code == "P1_SCANNER_TIMEOUT"
    assert gitleaks.execution_status is ExecutionStatus.COMPLETED
    command = launch.call_args_list[0].args[0]
    assert launch.call_args_list[1].args[0] == [
        "docker", "rm", "-f", command[command.index("--name") + 1]
    ]


def test_missing_docker_is_a_required_scanner_failure(
    context: ScanContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        scanner_runner.subprocess, "run", Mock(side_effect=FileNotFoundError)
    )
    result = asyncio.run(Analyzer().analyze(context))
    assert all(
        item.execution_status is ExecutionStatus.FAILED
        and item.error_code == "P1_DOCKER_NOT_FOUND"
        for item in result.executions
    )


def test_rules_from_inspected_folder_are_rejected(
    context: ScanContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert context.workspace is not None
    rules = context.workspace / "rules.yml"
    rules.touch()
    monkeypatch.setenv("COMMISSAR_P1_SEMGREP_RULES", str(rules))
    launch = Mock(return_value=subprocess.CompletedProcess("docker", 0))
    monkeypatch.setattr(scanner_runner.subprocess, "run", launch)

    semgrep, gitleaks = asyncio.run(Analyzer().analyze(context)).executions

    assert semgrep.error_code == "P1_INVALID_SCANNER_CONFIG"
    assert gitleaks.execution_status is ExecutionStatus.COMPLETED
    assert launch.call_count == 1
