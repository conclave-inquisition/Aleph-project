"""읽기 전용 Docker 컨테이너에서 필수 정적 분석기를 실행한다."""

import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from contracts.models_v1_2_3 import AnalyzerExecution, ExecutionStatus

SCAN_TIMEOUT_SECONDS = 15
GITLEAKS_FINDINGS_EXIT_CODE = 23


@dataclass(frozen=True)
class Scanner:
    name: str
    category: str
    env_prefix: str
    rules_target: str
    findings_exit_code: int
    arguments: tuple[str, ...]


SCANNERS = (
    Scanner(
        "semgrep",
        "SAST",
        "COMMISSAR_P1_SEMGREP",
        "/rules.yml",
        1,
        (
            "scan",
            "--config=/rules.yml",
            "--metrics=off",
            "--disable-version-check",
            "--strict",
            "--error",
            "/src",
        ),
    ),
    Scanner(
        "gitleaks",
        "SECRET",
        "COMMISSAR_P1_GITLEAKS",
        "/rules.toml",
        GITLEAKS_FINDINGS_EXIT_CODE,
        (
            "dir",
            "--config=/rules.toml",
            "--exit-code",
            str(GITLEAKS_FINDINGS_EXIT_CODE),
            "--redact=100",
            "--no-banner",
            "/src",
        ),
    ),
)


def run_scanner(run_id: UUID, workspace: Path, scanner: Scanner) -> AnalyzerExecution:
    """스캐너 한 개를 실행하고 원문 출력 없이 팀 공통 기록을 작성한다."""
    execution = AnalyzerExecution(
        run_id=run_id,
        analyzer_name=scanner.name,
        analyzer_category=scanner.category,
        required=True,
        execution_status=ExecutionStatus.FAILED,
        started_at=datetime.now(UTC),
    )
    try:
        _execute(execution, workspace, scanner)
    finally:
        execution.completed_at = datetime.now(UTC)
    return execution


def _execute(execution: AnalyzerExecution, workspace: Path, scanner: Scanner) -> None:
    # 실행 환경의 운영자 설정만 읽으며 검사 요청으로 이미지나 규칙을 바꿀 수 없다.
    image = os.getenv(f"{scanner.env_prefix}_IMAGE", "").strip()
    rules_value = os.getenv(f"{scanner.env_prefix}_RULES", "").strip()
    if not image or not rules_value:
        execution.error_code = "P1_SCANNER_NOT_CONFIGURED"
        return
    if image.startswith("-") or any(char.isspace() for char in image):
        execution.error_code = "P1_INVALID_SCANNER_CONFIG"
        return

    try:
        source = workspace.resolve(strict=True)
        rules = Path(rules_value).resolve(strict=True)
        if not source.is_dir() or not rules.is_file() or rules.is_relative_to(source):
            raise ValueError("Expected a scan directory and separate trusted rules.")
        source_mount = _read_only_mount(source, "/src")
        rules_mount = _read_only_mount(rules, scanner.rules_target)
    except (OSError, ValueError):
        execution.error_code = "P1_INVALID_SCANNER_CONFIG"
        return

    container = f"commissar-{scanner.name}-{uuid4().hex}"
    command = [
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=512m",
        "--cpus=1", "--pids-limit=256", "--log-driver=none",
        "--tmpfs", "/tmp:rw,size=64m", "--env", "HOME=/tmp", "--workdir", "/tmp",
        "--name", container, "--mount", source_mount, "--mount", rules_mount,
        "--entrypoint", scanner.name, image, *scanner.arguments,
    ]
    # 원문은 Python 출력과 Docker 로그 양쪽에 저장하지 않는다.
    redirects = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    try:
        result = subprocess.run(
            command, check=False, timeout=SCAN_TIMEOUT_SECONDS, **redirects
        )
    except FileNotFoundError:
        execution.error_code = "P1_DOCKER_NOT_FOUND"
    except subprocess.TimeoutExpired:
        execution.execution_status = ExecutionStatus.TIMEOUT
        execution.error_code = "P1_SCANNER_TIMEOUT"
        # Docker CLI가 종료된 뒤에도 남을 수 있는 컨테이너를 정리한다.
        try:
            cleanup = subprocess.run(
                ["docker", "rm", "-f", container], check=False, timeout=5, **redirects
            )
            if cleanup.returncode != 0:
                execution.error_message = "Scanner container removal could not be confirmed."
        except (OSError, subprocess.TimeoutExpired):
            execution.error_message = "Scanner container removal could not be confirmed."
    except OSError:
        execution.error_code = "P1_DOCKER_LAUNCH_ERROR"
    else:
        execution.exit_code = result.returncode
        if result.returncode == 0:
            execution.execution_status = ExecutionStatus.COMPLETED
        elif result.returncode == scanner.findings_exit_code:
            # 정규화가 연결되기 전에는 탐지 결과를 누락한 채 통과시키지 않는다.
            execution.error_code = "P1_FINDINGS_REQUIRE_NORMALIZATION"
        else:
            execution.error_code = "P1_SCANNER_EXIT_ERROR"


def _read_only_mount(path: Path, target: str) -> str:
    # Docker의 쉼표 구분 옵션으로 경로가 오인되지 않게 한다.
    if any(char in str(path) for char in (",", '"', "\r", "\n")):
        raise ValueError("Unsupported Docker mount path.")
    return f"type=bind,source={path},target={target},readonly"
