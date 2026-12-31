"""스캐너 HTTP 서비스. 설정은 create_app() 에서만 읽는다.

응답과 로그에는 요청 값, 경로, 예외 문장을 넣지 않는다.
"""
from __future__ import annotations

import asyncio
import hmac
import logging
import os
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.requests import ClientDisconnect

from core.app.bundle import run_dir_path, workspace_root
from core.scanner.engine import EngineConfigError, ScanEngine, ScanJob, load_engine
from core.scanner.protocol import MAX_RESPONSE_BYTES, PROTOCOL_VERSION, ScanRequest, ScanResponse, Stage

log = logging.getLogger("commissar.scanner")

_QUEUE_WAIT = 5.0
_MAX_BODY = 4096
_DEADLINE = {Stage.STAGE1: 15.0, Stage.STAGE2: 25.0}
_BEARER = "Bearer "


class ServiceConfigError(RuntimeError):
    """토큰이 짧거나 엔진을 정하지 않았다. 문장에 값은 넣지 않는다."""


class _Gate:
    """한 번에 검사 하나. 들어간 쪽이 leave 할 때까지 다음은 기다린다."""

    def __init__(self) -> None:
        self._busy = False
        self._cond = asyncio.Condition()

    async def enter(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        async with self._cond:
            while self._busy:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                try:
                    await asyncio.wait_for(self._cond.wait(), remaining)
                except (TimeoutError, asyncio.TimeoutError):  # noqa: UP041  3.10 은 별도 예외다
                    return False
            self._busy = True
            return True

    async def leave(self) -> None:
        async with self._cond:
            self._busy = False
            self._cond.notify_all()


def _error(status: int, code: str) -> JSONResponse:
    return JSONResponse({"error": code}, status_code=status)


def _authorized(header: str, token: str) -> bool:
    # 글자로 비교하면 ASCII 가 아닌 헤더에서 compare_digest 가 예외를 낸다. 바이트로 비교한다.
    given = header.encode("utf-8", "surrogateescape")
    return hmac.compare_digest(given, (_BEARER + token).encode("utf-8", "surrogateescape"))


def _log_fail(exc: BaseException, run_id: object) -> None:
    log.warning("검사 실패 %s %s", type(exc).__name__, run_id)


async def _read_body(request: Request) -> bytes | None:
    """실제 바이트가 4KiB 를 넘는 순간 멈춘다. Content-Length 는 보지 않는다."""
    total = 0
    parts: list[bytes] = []
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > _MAX_BODY:
            return None
        parts.append(chunk)
    return b"".join(parts)


def _checked(result: object, job: ScanJob) -> Response:
    """엔진 결과도 다시 검증한다. 통과하지 못하면 이유를 밝히지 않고 500."""
    # warnings=False: 형식이 틀리면 pydantic 이 값을 경고로 찍는다
    raw: Any = result.model_dump(warnings=False) if isinstance(result, ScanResponse) else result
    checked = ScanResponse.model_validate(raw)
    if checked.run_id != job.run_id or checked.stage != job.stage:
        log.warning("검사 실패 Mismatch %s", job.run_id)
        return _error(500, "INTERNAL")
    body = checked.model_dump_json().encode("utf-8")
    if len(body) > MAX_RESPONSE_BYTES:  # Core 가 어차피 거부한다. 원인을 여기 로그에 남긴다
        log.warning("검사 실패 ResponseTooLarge %s", job.run_id)
        return _error(500, "INTERNAL")
    return Response(body, media_type="application/json")


async def _execute(engine: ScanEngine, job: ScanJob, gate: _Gate) -> Response:
    """검사하고 응답까지 만든다. 요청한 쪽이 떠나도 끝까지 돌고, 끝난 뒤에 차례를 넘긴다."""
    try:
        return _checked(await asyncio.to_thread(engine.run, job), job)
    except (Exception, SystemExit) as exc:  # noqa: BLE001  SystemExit 를 놓치면 서비스가 꺼진다
        _log_fail(exc, job.run_id)
        return _error(500, "INTERNAL")
    finally:
        await gate.leave()


def create_app(engine: ScanEngine | None = None) -> FastAPI:
    """호출할 때만 환경변수를 읽는다. engine 을 넘기면 그 엔진을 쓴다."""
    token = os.environ.get("SCANNER_TOKEN", "")
    if len(token) < 32:
        raise ServiceConfigError("스캐너 토큰 설정이 없습니다")
    if engine is None:
        try:
            engine = load_engine()
        except EngineConfigError:
            raise ServiceConfigError("스캔 엔진 설정이 없습니다") from None
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, debug=False)
    gate = _Gate()
    running: set[asyncio.Task[Response]] = set()  # 참조가 없으면 도는 중에 지워질 수 있다

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "protocol": PROTOCOL_VERSION, "engine": type(engine).__name__}

    @app.post("/v1/scan")
    async def scan(request: Request) -> Response:
        if not _authorized(request.headers.get("authorization", ""), token):
            return _error(401, "UNAUTHORIZED")
        try:
            body = await _read_body(request)
            if body is None:
                return _error(422, "INVALID_REQUEST")
            model = ScanRequest.model_validate_json(body)
        except (ValueError, ClientDisconnect):  # pydantic 의 ValidationError 도 ValueError 다
            return _error(422, "INVALID_REQUEST")
        try:
            folder = run_dir_path(workspace_root(), model.run_id)
            found = folder is not None and not folder.is_symlink() and folder.is_dir()
        except OSError:
            found = False
        if not found:
            return _error(404, "WORKSPACE_NOT_FOUND")
        if not await gate.enter(_QUEUE_WAIT):
            return _error(503, "BUSY")
        job = ScanJob(
            run_id=model.run_id,
            stage=model.stage,
            workspace=folder,
            deadline=time.monotonic() + _DEADLINE[model.stage],
        )
        task = asyncio.create_task(_execute(engine, job, gate))
        running.add(task)
        task.add_done_callback(running.discard)
        # 이 요청이 취소돼도 검사는 계속된다. 차례는 _execute 가 끝날 때 넘어간다.
        return await asyncio.shield(task)

    return app

# END OF service.py
