"""스캐너 1단계. 형식, run_tool, SmokeEngine. DB·Docker 없음."""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from core.scanner.engine import EngineConfigError, ToolError, ToolResult, load_engine, run_tool
from core.scanner.protocol import (
    FindingCategory,
    ScannerFinding,
    ScanRequest,
    ScanResponse,
    Stage,
    ToolRun,
)
from core.scanner.smoke_engine import SmokeEngine, SmokeError

POSIX = os.name == "posix"


def _job(root: Path, stage: Stage):
    from core.scanner.engine import ScanJob

    return ScanJob(run_id=uuid4(), stage=stage, workspace=root, deadline=time.monotonic() + 5)


def _alive(pid: int) -> bool:
    state_path = Path(f"/proc/{pid}/stat")
    try:
        data = state_path.read_bytes()
    except OSError:
        return False
    mark = data.rfind(b")")
    state = data[mark + 2 :].split()[0]
    return state not in (b"Z", b"X")


def test_request_rejects_extra_and_bad_stage():
    run_id = uuid4()
    ok = ScanRequest(run_id=run_id, stage=Stage.STAGE1)
    assert ok.protocol == "1"
    assert ok.stage is Stage.STAGE1
    with pytest.raises(ValidationError):
        ScanRequest(run_id=run_id, stage="stage1", extra="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        ScanRequest(run_id=run_id, stage="stage3")  # type: ignore[arg-type]


def test_tool_run_error_code_matches_status():
    ToolRun(name="gitleaks", status="COMPLETED", exit_code=0, duration_ms=1)
    with pytest.raises(ValidationError):
        ToolRun(name="gitleaks", status="COMPLETED", error_code="P1_TOOL_TIMEOUT", duration_ms=0)
    with pytest.raises(ValidationError):
        ToolRun(name="semgrep", status="TIMEOUT", duration_ms=0)
    with pytest.raises(ValidationError):
        ToolRun(name="semgrep", status="FAILED", error_code="nope", duration_ms=0)


def test_scanner_finding_rejects_tampering_and_bad_rule():
    with pytest.raises(ValidationError):
        ScannerFinding(
            tool="semgrep", rule_id="ok.rule", category=FindingCategory.TAMPERING,
            severity="HIGH", title="x", description="", path="a.py",
        )
    with pytest.raises(ValidationError):
        ScannerFinding(
            tool="semgrep", rule_id="has space", category="SAST",
            severity="LOW", title="x", description="", path="a.py",
        )


def test_response_rejects_duplicates_and_unknown_tool():
    run_id = uuid4()
    tool = ToolRun(name="semgrep", status="COMPLETED", exit_code=0, duration_ms=0)
    with pytest.raises(ValidationError):
        ScanResponse(run_id=run_id, stage=Stage.STAGE2, tools=[tool, tool], analyzed=["a.py"])
    finding = ScannerFinding(
        tool="ruff", rule_id="r", category="CONFIG", severity="LOW",
        title="t", description="", path="a.py",
    )
    with pytest.raises(ValidationError):
        ScanResponse(run_id=run_id, stage=Stage.STAGE2, tools=[tool], findings=[finding], analyzed=["a.py"])
    with pytest.raises(ValidationError):
        ScanResponse(
            run_id=run_id, stage=Stage.STAGE2, tools=[tool],
            analyzed=["a.py"], not_analyzed=[{"path": "a.py", "reason": "NOT_CODE"}],
        )


def test_response_hides_nothing_about_decision_fields():
    fields = set(ScanResponse.model_fields)
    assert "decision" not in fields
    assert "PASS" not in str(ScanResponse.model_json_schema())


def test_load_engine_rejects_empty_and_does_not_echo_spec(monkeypatch):
    monkeypatch.delenv("COMMISSAR_SCAN_ENGINE", raising=False)
    with pytest.raises(EngineConfigError) as empty:
        load_engine()
    assert "Smoke" not in str(empty.value)
    bad = "/tmp/not-an-engine:Engine"
    with pytest.raises(EngineConfigError) as echoed:
        load_engine(bad)
    assert bad not in str(echoed.value)
    assert "/tmp" not in str(echoed.value)


def test_load_smoke_engine_warns_once(caplog):
    caplog.set_level(logging.WARNING, logger="commissar.scanner")
    engine = load_engine("core.scanner.smoke_engine:SmokeEngine")
    assert isinstance(engine, SmokeEngine)
    assert "시험용 엔진: 실제 검사를 하지 않음" in caplog.text
    assert "COMMISSAR-SMOKE" not in caplog.text


def test_run_tool_success_and_separate_streams(tmp_path):
    code = "import sys; sys.stdout.write('out'); sys.stderr.write('err')"
    result = run_tool([sys.executable, "-c", code], time.monotonic() + 5, tmp_path, 1000)
    assert result.exit_code == 0
    assert result.stdout == b"out"
    assert result.stderr == b"err"
    assert result.timed_out is False
    assert result.overflow is False


def test_run_tool_hides_missing_directory(tmp_path):
    missing = tmp_path / "missing-dir"
    with pytest.raises(ToolError) as caught:
        run_tool([sys.executable, "-c", "print(1)"], time.monotonic() + 2, missing, 100)
    assert str(missing) not in str(caught.value)
    assert "missing-dir" not in str(caught.value)


def test_run_tool_drops_scanner_token(monkeypatch, tmp_path):
    monkeypatch.setenv("SCANNER_TOKEN", "x" * 40)
    monkeypatch.setenv("LANG", "C")
    code = "import os, sys; sys.stdout.write('\\n'.join(sorted(os.environ)))"
    result = run_tool([sys.executable, "-c", code], time.monotonic() + 5, tmp_path, 10000)
    assert result.exit_code == 0
    assert "SCANNER_TOKEN" not in result.stdout.decode().split()
    assert b"x" * 40 not in result.stdout
    assert b"x" * 40 not in result.stderr
    env_bin = "/usr/bin/env"
    if POSIX and os.path.exists(env_bin):
        listed = run_tool([env_bin], time.monotonic() + 5, tmp_path, 10000)
        assert listed.exit_code == 0
        keys = {line.split("=", 1)[0] for line in listed.stdout.decode().splitlines() if "=" in line}
        assert keys <= {"PATH", "HOME", "LANG"}
        assert "SCANNER_TOKEN" not in keys


def test_run_tool_timeout(tmp_path):
    started = time.monotonic()
    result = run_tool(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        started + 0.6, tmp_path, 10000,
    )
    assert result.timed_out is True
    assert result.overflow is False
    assert result.exit_code is None
    assert time.monotonic() - started < 8


def test_run_tool_output_cap(tmp_path):
    code = "import sys, time; sys.stdout.write('A' * 200000); sys.stdout.flush(); time.sleep(60)"
    started = time.monotonic()
    result = run_tool([sys.executable, "-c", code], started + 8, tmp_path, 1024)
    assert result.overflow is True
    assert result.timed_out is False
    assert len(result.stdout) + len(result.stderr) <= 1024
    assert time.monotonic() - started < 8


@pytest.mark.skipif(not POSIX, reason="프로세스 그룹 종료는 리눅스에서만 확인")
def test_timeout_kills_grandchild(tmp_path):
    flag = tmp_path / "child-pid"
    script = tmp_path / "sleep.py"
    script.write_text(
        "import os, sys, time, pathlib\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "    time.sleep(60)\n"
        "else:\n"
        "    time.sleep(60)\n",
        encoding="utf-8",
    )
    started = time.monotonic()
    result = run_tool([sys.executable, str(script), os.fspath(flag)], started + 1.0, tmp_path, 100000)
    assert result.timed_out is True
    assert time.monotonic() - started < 8
    for _ in range(50):
        if flag.exists():
            break
        time.sleep(0.02)
    assert flag.exists()
    child = int(flag.read_text(encoding="utf-8"))
    assert _alive(child) is False


@pytest.mark.skipif(not POSIX, reason="프로세스 그룹 종료는 리눅스에서만 확인")
def test_overflow_kills_grandchild(tmp_path):
    flag = tmp_path / "child-pid"
    script = tmp_path / "spill.py"
    script.write_text(
        "import os, sys, time, pathlib\n"
        "flag = pathlib.Path(sys.argv[1])\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    flag.write_text(str(os.getpid()))\n"
        "    time.sleep(60)\n"
        "else:\n"
        "    for _ in range(200):\n"
        "        if flag.exists():\n"
        "            break\n"
        "        time.sleep(0.01)\n"
        "    sys.stdout.write('B' * 200000)\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(60)\n",
        encoding="utf-8",
    )
    started = time.monotonic()
    result = run_tool([sys.executable, str(script), os.fspath(flag)], started + 8, tmp_path, 1024)
    assert result.overflow is True
    assert len(result.stdout) <= 1024
    assert time.monotonic() - started < 8
    for _ in range(50):
        if flag.exists():
            break
        time.sleep(0.02)
    assert flag.exists()
    child = int(flag.read_text(encoding="utf-8"))
    assert _alive(child) is False


def test_small_overflow_is_seen_before_deadline(tmp_path):
    """상한을 조금만 넘어도 시간 제한까지 기다리지 않는다."""
    code = "import sys, time; sys.stdout.write('A' * 3000); sys.stdout.flush(); time.sleep(60)"
    started = time.monotonic()
    result = run_tool([sys.executable, "-c", code], started + 20, tmp_path, 1024)
    assert result.overflow is True
    assert result.timed_out is False
    assert len(result.stdout) == 1024
    assert time.monotonic() - started < 10


def test_overflow_at_exit_is_not_success(tmp_path):
    code = "import sys; sys.stdout.write('A' * 3000)"
    result = run_tool([sys.executable, "-c", code], time.monotonic() + 10, tmp_path, 1024)
    assert result.overflow is True
    assert result.exit_code is None


def test_output_exactly_at_cap_is_success(tmp_path):
    code = "import sys; sys.stdout.write('A' * 1024)"
    result = run_tool([sys.executable, "-c", code], time.monotonic() + 10, tmp_path, 1024)
    assert (result.exit_code, result.overflow, len(result.stdout)) == (0, False, 1024)


def test_expired_deadline_does_not_start_tool(tmp_path):
    flag = tmp_path / "started"
    code = "import pathlib, sys; pathlib.Path(sys.argv[1]).touch()"
    result = run_tool([sys.executable, "-c", code, os.fspath(flag)], time.monotonic() - 1, tmp_path, 100)
    assert result.timed_out is True
    assert not flag.exists()


def test_result_repr_hides_output():
    assert "TOOL-OUTPUT" not in repr(ToolResult(0, b"TOOL-OUTPUT", b"TOOL-OUTPUT", False, False))


def _spawn_child(tmp_path: Path, *, new_session: bool, quiet: bool, stay: bool) -> tuple[Path, list[str]]:
    flag = tmp_path / "child-pid"
    script = tmp_path / "spawn.py"
    script.write_text(
        "import pathlib, subprocess, sys, time\n"
        f"out = {'subprocess.DEVNULL' if quiet else 'None'}\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
        f"                         stdout=out, stderr=out, start_new_session={new_session})\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid))\n"
        + ("time.sleep(60)\n" if stay else ""),
        encoding="utf-8",
    )
    return flag, [sys.executable, os.fspath(script), os.fspath(flag)]


@pytest.mark.skipif(not POSIX, reason="프로세스 종료 확인은 리눅스에서만")
def test_success_leaves_no_background_child(tmp_path):
    """도구가 정상으로 끝나도 뒤에 남긴 프로세스는 정리한다."""
    flag, argv = _spawn_child(tmp_path, new_session=False, quiet=True, stay=False)
    result = run_tool(argv, time.monotonic() + 10, tmp_path, 1000)
    assert result.exit_code == 0
    assert _alive(int(flag.read_text(encoding="utf-8"))) is False


@pytest.mark.skipif(not POSIX, reason="프로세스 종료 확인은 리눅스에서만")
def test_child_in_new_session_does_not_hang(tmp_path):
    """자식이 새 세션으로 나가 출력을 잡고 있어도 멈추지 않고 함께 끝낸다."""
    flag, argv = _spawn_child(tmp_path, new_session=True, quiet=False, stay=True)
    box: list[object] = []
    worker = threading.Thread(
        target=lambda: box.append(run_tool(argv, time.monotonic() + 2, tmp_path, 1000)), daemon=True)
    worker.start()
    worker.join(timeout=15)
    child = int(flag.read_text(encoding="utf-8"))
    try:
        assert not worker.is_alive(), "run_tool 이 돌아오지 않는다"
        assert isinstance(box[0], ToolResult) and box[0].timed_out is True
        assert _alive(child) is False
    finally:
        if _alive(child):
            subprocess.run(["kill", "-9", str(child)], check=False)


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_smoke_clean_lists_every_file_once(tmp_path):
    _write(tmp_path, "src/app.py", "print(1)\n")
    _write(tmp_path, "README.md", "hello\n")
    job = _job(tmp_path, Stage.STAGE1)
    result = SmokeEngine().run(job)
    assert result.findings == []
    assert result.run_id == job.run_id
    assert result.stage is Stage.STAGE1
    assert [tool.name for tool in result.tools] == ["gitleaks", "filetype"]
    assert all(tool.status == "COMPLETED" and tool.error_code is None for tool in result.tools)
    assert result.analyzed == ["README.md", "src/app.py"]
    assert result.not_analyzed == []


def test_smoke_block_only_on_stage1_and_does_not_echo_body(tmp_path, caplog):
    caplog.set_level(logging.WARNING, logger="commissar.scanner")
    body = "UNIQUE-BODY-STRING\nCOMMISSAR-SMOKE-BLOCK\n"
    _write(tmp_path, "cfg.txt", body)
    _write(tmp_path, "COMMISSAR-SMOKE-BLOCK.txt", "no marker inside\n")
    stage1 = SmokeEngine().run(_job(tmp_path, Stage.STAGE1))
    assert len(stage1.findings) == 1
    found = stage1.findings[0]
    assert found.category is FindingCategory.SECRET
    assert found.severity.value == "CRITICAL"
    assert found.path == "cfg.txt"
    assert found.tool == "gitleaks"
    assert "UNIQUE-BODY-STRING" not in found.title
    assert "UNIQUE-BODY-STRING" not in found.description
    assert "UNIQUE-BODY-STRING" not in caplog.text
    dumped = stage1.model_dump_json()
    assert "UNIQUE-BODY-STRING" not in dumped
    stage2 = SmokeEngine().run(_job(tmp_path, Stage.STAGE2))
    assert stage2.findings == []
    assert [tool.name for tool in stage2.tools] == ["semgrep", "ruff"]
    assert all(tool.status == "COMPLETED" for tool in stage2.tools)


def test_smoke_review_on_stage2(tmp_path):
    _write(tmp_path, "src/login.py", "COMMISSAR-SMOKE-REVIEW\n")
    stage1 = SmokeEngine().run(_job(tmp_path, Stage.STAGE1))
    assert stage1.findings == []
    stage2 = SmokeEngine().run(_job(tmp_path, Stage.STAGE2))
    assert len(stage2.findings) == 1
    found = stage2.findings[0]
    assert found.category.value == "SAST"
    assert found.severity.value == "MEDIUM"
    assert found.tool == "semgrep"
    assert found.path == "src/login.py"
    assert stage2.tools[0].findings_count == 1
    assert stage2.tools[1].name == "ruff"
    assert stage2.tools[1].findings_count == 0


def test_smoke_timeout_beats_review_and_does_not_wait(tmp_path):
    _write(tmp_path, "a.py", "COMMISSAR-SMOKE-TIMEOUT\nCOMMISSAR-SMOKE-REVIEW\n")
    started = time.monotonic()
    result = SmokeEngine().run(_job(tmp_path, Stage.STAGE2))
    assert time.monotonic() - started < 2
    assert result.findings == []
    semgrep, ruff = result.tools
    assert semgrep.name == "semgrep"
    assert semgrep.status == "TIMEOUT"
    assert semgrep.error_code == "P1_TOOL_TIMEOUT"
    assert ruff.status == "COMPLETED"
    assert ruff.error_code is None


def test_smoke_skips_symlink(tmp_path):
    if not POSIX:
        pytest.skip("심볼릭 링크는 리눅스에서만 확인")
    _write(tmp_path, "real.py", "print(1)\n")
    os.symlink(tmp_path / "real.py", tmp_path / "link.py")
    result = SmokeEngine().run(_job(tmp_path, Stage.STAGE1))
    assert result.analyzed == ["real.py"]


@pytest.mark.skipif(sys.platform != "linux", reason="UTF-8 이 아닌 파일 이름은 리눅스에서만 만들 수 있다")
def test_smoke_non_utf8_name_fails_without_echo(tmp_path):
    with open(os.path.join(os.fsencode(tmp_path), b"bad\xff.py"), "wb") as handle:
        handle.write(b"x")
    with pytest.raises(SmokeError) as caught:
        SmokeEngine().run(_job(tmp_path, Stage.STAGE1))
    assert "bad" not in str(caught.value)


@pytest.mark.skipif(not POSIX or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="root 는 권한에 막히지 않는다")
def test_smoke_unreadable_folder_fails(tmp_path):
    """못 읽는 폴더를 조용히 건너뛰면 그 안의 파일이 검사에서 빠진다."""
    _write(tmp_path, "locked/a.py", "x")
    (tmp_path / "locked").chmod(0)
    try:
        with pytest.raises(SmokeError):
            SmokeEngine().run(_job(tmp_path, Stage.STAGE1))
    finally:
        (tmp_path / "locked").chmod(0o700)

# END OF test_scanner_engine.py
