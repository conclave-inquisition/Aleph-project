"""스캐너 엔진 자리와 도구 실행.

도구의 출력, 인자, 경로는 로그와 예외 문장에 넣지 않는다.
"""
from __future__ import annotations

import importlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from uuid import UUID

from core.scanner.protocol import ScanResponse, Stage


KILL_SECONDS = 2.0  # 끝내라고 한 뒤 기다리는 시간


class ToolError(RuntimeError):
    """도구를 실행하거나 끝내지 못했다. 문장에 경로·출력을 넣지 않는다."""


class EngineConfigError(RuntimeError):
    """COMMISSAR_SCAN_ENGINE 이 비었거나 불러올 수 없다."""


@dataclass(frozen=True)
class ToolResult:
    """출력은 상한까지만 담는다. 넘치거나 시간을 넘기면 해당 표시만 세운다."""

    exit_code: int | None
    # repr 에서 뺀다. 로그나 예외에 결과 객체가 찍혀도 도구 출력이 새지 않게.
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    timed_out: bool
    overflow: bool


@dataclass(frozen=True)
class ScanJob:
    run_id: UUID
    stage: Stage
    workspace: Path  # 읽기 전용
    deadline: float  # time.monotonic() 기준. 이 시각을 넘기지 않는다


class ScanEngine(Protocol):
    def run(self, job: ScanJob) -> ScanResponse: ...


@dataclass
class _Capture:
    max_output: int
    total: int = 0
    overflow: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, chunk: bytes, sink: list[bytes]) -> bool:
        with self.lock:
            if self.overflow:
                return False
            room = self.max_output - self.total
            if room <= 0:
                self.overflow = True
                return False
            if len(chunk) > room:
                sink.append(chunk[:room])
                self.total += room
                self.overflow = True
                return False
            sink.append(chunk)
            self.total += len(chunk)
            return True


def _tool_env() -> dict[str, str]:
    """PATH·HOME·LANG 만 넘긴다. SCANNER_TOKEN 이 도구로 가지 않게."""
    env: dict[str, str] = {}
    keys = ("PATH", "HOME", "LANG")
    if os.name == "nt":  # 개발 PC 시험용. SYSTEMROOT 가 없으면 Windows 프로그램이 시작하지 못한다
        keys += ("SYSTEMROOT", "TEMP", "TMP")
    for key in keys:
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def _proc_info(pid: int) -> tuple[bytes, int, int] | None:
    """리눅스 /proc 의 (상태, 부모, 프로세스 그룹). Z·X 는 이미 끝난 것이다."""
    if os.name != "posix" or pid <= 0:
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    # 이름에 괄호와 빈칸이 들어갈 수 있어 마지막 ")" 뒤부터 읽는다
    fields = data[data.rfind(b")") + 1 :].split()
    try:
        return fields[0], int(fields[1]), int(fields[2])
    except (IndexError, ValueError):
        return None


def _live_tree(root: int) -> list[int]:
    """root 의 그룹과 자손 중 아직 돌아가는 것. setsid 로 그룹을 나간 자식도 부모를 따라 찾는다."""
    if os.name != "posix" or root <= 1:
        return []
    table: dict[int, tuple[bytes, int, int]] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            info = _proc_info(int(name))
            if info is not None:
                table[int(name)] = info
    tree = {pid for pid, info in table.items() if info[2] == root} | {root}
    grew = True
    while grew:
        more = {pid for pid, info in table.items() if info[1] in tree} - tree
        tree |= more
        grew = bool(more)
    return [pid for pid in tree if pid in table and table[pid][0] not in (b"Z", b"X")]


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """돌아가는 것이 없을 때까지 끝낸다. 리더를 거두기(wait) 전에 불러야 번호가 재사용되지 않는다."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, shell=False, timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
        return
    end = time.monotonic() + KILL_SECONDS
    while True:
        alive = _live_tree(proc.pid)
        if not alive:
            return
        if time.monotonic() >= end:
            raise ToolError("프로세스를 끝내지 못했습니다")
        # 부모가 먼저 죽으면 자손을 찾을 수 없으므로, 찾은 것을 한 번에 모두 끝낸다
        for pid in alive:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                continue
            except OSError:
                raise ToolError("프로세스를 끝내지 못했습니다") from None
        time.sleep(0.02)


def _read_pipe(pipe: object, sink: list[bytes], capture: _Capture) -> None:
    """파이프는 읽는 스레드만 닫는다. 다른 스레드가 닫으면 읽기와 서로 기다리며 멈출 수 있다."""
    try:
        while True:
            chunk = pipe.read(65536)  # type: ignore[attr-defined]
            if not chunk or not capture.add(chunk, sink):
                break
    except OSError:
        return
    finally:
        try:
            pipe.close()  # type: ignore[attr-defined]
        except OSError:
            pass


def _leader_done(proc: subprocess.Popen[bytes]) -> bool:
    """리더가 끝났는지. 리눅스에서는 거두지 않고 상태만 본다."""
    if os.name != "posix":
        return proc.poll() is not None
    info = _proc_info(proc.pid)
    return info is None or info[0] in (b"Z", b"X")


def run_tool(argv: Sequence[str], deadline: float, cwd: Path, max_output: int) -> ToolResult:
    """shell 없이 도구를 돌린다. 어떻게 끝나든 돌아올 때 도구의 프로세스를 남기지 않는다.

    시간 초과와 출력 초과는 예외가 아니라 결과의 표시로 알린다.
    정리하지 못한 프로세스가 있으면 ToolError 를 낸다.
    """
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise ToolError("명령을 실행하지 못했습니다")
    if not argv or not all(isinstance(part, str) and part for part in argv):
        raise ToolError("명령을 실행하지 못했습니다")
    if not isinstance(max_output, int) or max_output < 1:
        raise ToolError("명령을 실행하지 못했습니다")
    if time.monotonic() >= deadline:
        return ToolResult(exit_code=None, stdout=b"", stderr=b"", timed_out=True, overflow=False)
    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=os.fspath(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # 버퍼를 두면 64KiB 가 찰 때까지 읽기가 멈춰 출력 초과를 늦게 안다
            bufsize=0,
            env=_tool_env(),
            start_new_session=True,
            shell=False,
        )
    except (OSError, ValueError):
        raise ToolError("명령을 실행하지 못했습니다") from None

    stdout: list[bytes] = []
    stderr: list[bytes] = []
    capture = _Capture(max_output)
    threads = [
        threading.Thread(target=_read_pipe, args=(proc.stdout, stdout, capture), daemon=True),
        threading.Thread(target=_read_pipe, args=(proc.stderr, stderr, capture), daemon=True),
    ]
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        while not capture.overflow:
            if _leader_done(proc) and not any(thread.is_alive() for thread in threads):
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.02)
    finally:
        # 정상 종료여도 뒤에 남긴 자식이 있을 수 있어 항상 정리한다
        _kill_tree(proc)
        try:
            proc.wait(timeout=KILL_SECONDS)
        except subprocess.TimeoutExpired:
            raise ToolError("프로세스를 끝내지 못했습니다") from None
    for thread in threads:
        thread.join(timeout=KILL_SECONDS)
    if any(thread.is_alive() for thread in threads):
        # 추적에서 벗어난 프로세스가 출력을 아직 잡고 있다
        raise ToolError("프로세스를 끝내지 못했습니다")

    # 리더가 끝나는 순간에 상한을 넘겼을 수도 있어 마지막에 다시 본다
    overflow = capture.overflow
    timed_out = timed_out and not overflow
    return ToolResult(
        exit_code=None if (timed_out or overflow) else proc.returncode,
        stdout=b"".join(stdout),
        stderr=b"".join(stderr),
        timed_out=timed_out,
        overflow=overflow,
    )


def load_engine(spec: str | None = None) -> ScanEngine:
    """COMMISSAR_SCAN_ENGINE="패키지.모듈:클래스". 비어 있으면 실패한다. 기본 엔진은 없다."""
    if spec is None:
        spec = os.environ.get("COMMISSAR_SCAN_ENGINE", "")
    spec = spec.strip()
    if spec.count(":") != 1 or "/" in spec or "\\" in spec or "\n" in spec:
        raise EngineConfigError("스캔 엔진 설정이 없습니다")
    module_name, class_name = spec.split(":", 1)
    module_name = module_name.strip()
    class_name = class_name.strip()
    if not module_name or not class_name:
        raise EngineConfigError("스캔 엔진 설정이 없습니다")
    try:
        module = importlib.import_module(module_name)
        engine = getattr(module, class_name)()
    except Exception:  # noqa: BLE001  불러오기 실패 이유에 경로가 섞이지 않게
        raise EngineConfigError("스캔 엔진을 불러오지 못했습니다") from None
    run = getattr(engine, "run", None)
    if not callable(run):
        raise EngineConfigError("스캔 엔진을 불러오지 못했습니다")
    return engine

# END OF engine.py
