"""스캐너 호출. 응답은 확인을 통과하기 전에는 결과로 쓰지 않는다.

토큰·URL·경로·응답 본문은 로그와 예외와 repr 에 넣지 않는다.
"""
from __future__ import annotations

import asyncio
import http.client
import logging
import os
import socket
import stat
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from contracts.models_v1_2_3 import AnalyzerExecution, ExecutionStatus, FindingBundle
from core.app.interfaces import ScanContext, StaticAnalysisResult
from core.app.prescan import fingerprint
from core.scanner.protocol import (
    MAX_RESPONSE_BYTES,
    REQUIRED_TOOLS,
    ScanRequest,
    ScanResponse,
    Stage,
)

log = logging.getLogger("commissar.scanner.client")

# Core 가 기다리는 전체 시간. 소켓 제한만으로는 조금씩 오는 응답을 못 막는다.
_CORE_WAIT = {Stage.STAGE1: 25.0, Stage.STAGE2: 35.0}


class _WorkspaceError(Exception):
    """작업 폴더를 파일 목록으로 만들 수 없다. 문장에 경로는 넣지 않는다."""


class _Expired(Exception):
    """전체 시간 제한을 넘겼다."""


class _BadResponse(Exception):
    """HTTP 응답으로 읽을 수 없거나 너무 크다."""


@dataclass(frozen=True)
class _Target:
    host: str
    port: int
    path: str
    token: str = field(repr=False)


class _Cutter:
    """시간이 지나거나 취소되면 소켓을 끊는다. 읽던 스레드는 바로 깨어난다.

    http.client 는 헤더를 읽은 뒤 conn.sock 을 비운다. 그래서 연결 직후의 소켓을 따로 들고 있어야
    본문이 조금씩 올 때도 끊을 수 있다.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self.fired = False

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock
            fired = self.fired
        if fired:
            self.cut()

    def cut(self) -> None:
        with self._lock:
            self.fired = True
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _failed(ctx: ScanContext, stage: Stage, code: str, status: ExecutionStatus) -> StaticAnalysisResult:
    now = datetime.now(timezone.utc)  # noqa: UP017  3.10 에는 datetime.UTC 가 없다
    executions = [
        AnalyzerExecution(
            run_id=ctx.run_id,
            analyzer_name=name,
            analyzer_category=category,
            required=True,
            execution_status=status,
            findings_count=0,
            output_ref=None,
            error_code=code,
            error_message=None,
            started_at=now,
            completed_at=now,
        )
        for name, category in REQUIRED_TOOLS[stage].items()
    ]
    return StaticAnalysisResult(executions=executions, findings=[])


def _log_fail(code: str, run_id: object) -> None:
    log.warning("스캐너 호출 실패 %s %s", code, run_id)


def _fail(
    ctx: ScanContext, stage: Stage, code: str, status: ExecutionStatus = ExecutionStatus.FAILED,
) -> StaticAnalysisResult:
    _log_fail(code, ctx.run_id)
    return _failed(ctx, stage, code, status)


def _list_files(root: Path) -> set[str]:
    """일반 파일의 상대 경로. 링크·특수 파일·읽기 실패는 건너뛰지 않고 실패다."""
    try:
        info = root.lstat()
    except OSError:
        raise _WorkspaceError from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise _WorkspaceError

    def stop(_exc: OSError) -> None:
        raise _WorkspaceError from None

    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, onerror=stop, followlinks=False):
        for name in dirnames:
            try:
                mode = (Path(dirpath) / name).lstat().st_mode
            except OSError:
                raise _WorkspaceError from None
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise _WorkspaceError
        for name in filenames:
            child = Path(dirpath) / name
            try:
                mode = child.lstat().st_mode
            except OSError:
                raise _WorkspaceError from None
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise _WorkspaceError
            found.add(child.relative_to(root).as_posix())
    return found


def _target() -> _Target | None:
    """설정이 없거나 쓸 수 없으면 None. 스캐너는 내부 전용 네트워크에 있어 http 만 쓴다."""
    token = os.environ.get("SCANNER_TOKEN", "")
    # 줄바꿈이 섞인 토큰은 http.client 가 토큰을 담은 예외를 낸다. 그 전에 거른다.
    if not token or not all("!" <= char <= "~" for char in token):
        return None
    try:
        parts = urlsplit(os.environ.get("COMMISSAR_SCANNER_URL", "").strip())
        port = parts.port or 80
    except ValueError:
        return None
    if parts.scheme != "http" or not parts.hostname or parts.query or parts.fragment or parts.username:
        return None
    return _Target(parts.hostname, port, parts.path.rstrip("/") + "/v1/scan", token)


def _exchange(target: _Target, body: bytes, budget: float, cutter: _Cutter) -> tuple[int, bytes]:
    """요청 하나를 보내고 (상태, 본문)을 돌려준다. budget 은 연결부터 마지막 바이트까지의 전체 시간."""
    deadline = time.monotonic() + budget
    conn = http.client.HTTPConnection(target.host, target.port, timeout=budget)
    timer = threading.Timer(budget, cutter.cut)
    timer.name = "scanner-deadline"
    timer.daemon = True
    timer.start()
    resp: http.client.HTTPResponse | None = None
    try:
        conn.connect()
        cutter.watch(conn.sock)
        conn.request("POST", target.path, body=body, headers={
            "Authorization": "Bearer " + target.token,
            "Content-Type": "application/json",
            "Connection": "close",
        })
        resp = conn.getresponse()  # 302 도 따라가지 않는다
        # 200 이 아니면 본문을 읽지 않는다
        raw = resp.read(MAX_RESPONSE_BYTES + 1) if resp.status == 200 else b""
        if cutter.fired or time.monotonic() >= deadline:
            raise _Expired
        if len(raw) > MAX_RESPONSE_BYTES:
            raise _BadResponse
        return resp.status, raw
    except TimeoutError:
        raise _Expired from None
    except (OSError, http.client.HTTPException) as exc:
        if cutter.fired or time.monotonic() >= deadline:
            raise _Expired from None
        if isinstance(exc, http.client.HTTPException) and not isinstance(exc, OSError):
            raise _BadResponse from None
        raise OSError from None  # 원래 문장에는 주소가 들어 있을 수 있다
    finally:
        timer.cancel()
        if resp is not None:
            resp.close()
        conn.close()
        timer.join()


def _convert(checked: ScanResponse, ctx: ScanContext, stage: Stage) -> StaticAnalysisResult:
    now = datetime.now(timezone.utc)  # noqa: UP017  3.10 에는 datetime.UTC 가 없다
    repo = ctx.request.repository.full_name
    grouped: dict[str, list] = {}
    findings: list[FindingBundle] = []
    for item in checked.findings:
        grouped.setdefault(item.tool, []).append(item)
        findings.append(FindingBundle(
            run_id=ctx.run_id,
            repository_full_name=repo,
            fingerprint=fingerprint(repo, item.rule_id, item.path, "" if item.start_line is None else str(item.start_line)),
            rule_id=item.rule_id,
            analyzer_name=item.tool,
            category=item.category,
            severity=item.severity,
            title=item.title,
            description=item.description,
            file_path=item.path,
            start_line=item.start_line,
            end_line=item.end_line,
            confidence=item.confidence,
            remediation=item.remediation,
            evidences=[],
            observed_at=now,
        ))
    categories = REQUIRED_TOOLS[stage]
    executions = [
        AnalyzerExecution(
            run_id=ctx.run_id,
            analyzer_name=tool.name,
            analyzer_version=tool.version,
            analyzer_category=categories.get(tool.name, "CONFIG"),
            required=True,
            execution_status=ExecutionStatus(tool.status),
            exit_code=tool.exit_code,
            findings_count=len(grouped.get(tool.name, ())),
            output_ref=None,
            error_code=tool.error_code,
            error_message=None,
            started_at=now - timedelta(milliseconds=min(tool.duration_ms, 600_000)),
            completed_at=now,
        )
        for tool in checked.tools
    ]
    return StaticAnalysisResult(executions=executions, findings=findings)


def _accept(raw: bytes, ctx: ScanContext, stage: Stage, files: set[str]) -> StaticAnalysisResult:
    try:
        checked = ScanResponse.model_validate_json(raw)
    except ValueError:  # pydantic 의 ValidationError 도 ValueError 다
        return _fail(ctx, stage, "P1_SCANNER_BAD_RESPONSE")
    if checked.run_id != ctx.run_id or checked.stage != stage:
        return _fail(ctx, stage, "P1_SCANNER_BAD_RESPONSE")
    names = {tool.name for tool in checked.tools}
    if not set(REQUIRED_TOOLS[stage]).issubset(names):
        return _fail(ctx, stage, "P1_SCANNER_BAD_RESPONSE")
    covered = set(checked.analyzed) | {item.path for item in checked.not_analyzed}
    if covered != files or any(item.path not in files for item in checked.findings):
        return _fail(ctx, stage, "P1_COVERAGE_MISMATCH")
    return _convert(checked, ctx, stage)


def _by_status(ctx: ScanContext, stage: Stage, status: int) -> StaticAnalysisResult:
    if status == 401:
        code = "P1_SCANNER_AUTH"
    elif status == 503:
        code = "P1_SCANNER_BUSY"
    else:
        code = "P1_SCANNER_BAD_RESPONSE"
    return _fail(ctx, stage, code)


class ScannerClient:
    """COMMISSAR_SCANNER_URL 과 SCANNER_TOKEN. 하나라도 없으면 호출은 전부 실패다."""

    def __init__(self, timeout: float | None = None) -> None:
        self._timeout = timeout

    async def run_stage(self, ctx: ScanContext, stage: Stage) -> StaticAnalysisResult:
        """취소를 빼고는 예외를 내지 않는다. 실패는 필수 도구의 실행 기록으로 돌려준다."""
        try:
            return await self._run(ctx, stage)
        except _WorkspaceError:
            return _fail(ctx, stage, "P1_WORKSPACE_UNAVAILABLE")
        except _Expired:
            return _fail(ctx, stage, "P1_SCANNER_TIMEOUT", ExecutionStatus.TIMEOUT)
        except _BadResponse:
            return _fail(ctx, stage, "P1_SCANNER_BAD_RESPONSE")
        except OSError:
            return _fail(ctx, stage, "P1_SCANNER_UNREACHABLE")
        except Exception as exc:  # noqa: BLE001  예외 문장은 올리지 않는다
            _log_fail(type(exc).__name__, ctx.run_id)
            return _failed(ctx, stage, "P1_SCANNER_BAD_RESPONSE", ExecutionStatus.FAILED)

    async def _run(self, ctx: ScanContext, stage: Stage) -> StaticAnalysisResult:
        if ctx.workspace is None:
            raise _WorkspaceError
        files = await asyncio.to_thread(_list_files, ctx.workspace)
        target = _target()
        if target is None:
            return _fail(ctx, stage, "P1_SCANNER_NOT_CONFIGURED")
        budget = self._timeout if self._timeout is not None else _CORE_WAIT[stage]
        body = ScanRequest(run_id=ctx.run_id, stage=stage).model_dump_json().encode()
        cutter = _Cutter()
        try:
            status, raw = await asyncio.to_thread(_exchange, target, body, budget, cutter)
        except asyncio.CancelledError:
            cutter.cut()  # 스레드는 멈출 수 없으므로 소켓을 끊어 스스로 끝나게 한다
            raise
        if status != 200:
            return _by_status(ctx, stage, status)
        return _accept(raw, ctx, stage, files)

# END OF scanner_client.py
