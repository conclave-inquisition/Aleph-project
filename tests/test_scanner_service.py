"""스캐너 서비스. DB·Docker 없음. ASGI 를 직접 호출한다."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from uuid import uuid4

import pytest

from core.scanner import service
from core.scanner.engine import ScanJob
from core.scanner.protocol import ScannerFinding, ScanResponse, Stage, ToolRun
from core.scanner.service import ServiceConfigError, create_app

TOKEN = "t" * 32
POSIX = os.name == "posix"


def _ok(job: ScanJob) -> ScanResponse:
    names = ("gitleaks", "filetype") if job.stage is Stage.STAGE1 else ("semgrep", "ruff")
    return ScanResponse(
        run_id=job.run_id,
        stage=job.stage,
        tools=[ToolRun(name=name, status="COMPLETED", exit_code=0, duration_ms=0) for name in names],
        findings=[],
    )


class _Engine:
    def __init__(self) -> None:
        self.seen: list[float] = []

    def run(self, job: ScanJob) -> ScanResponse:
        self.seen.append(job.deadline - time.monotonic())
        return _ok(job)


async def _call(app, method, path, headers=None, chunks=None):
    """청크가 더 있는데도 읽기를 멈추면 pulled 가 청크 수보다 작다."""
    payload = list(chunks or [])
    pulled = 0
    sent: dict = {}

    async def receive():
        nonlocal pulled
        if pulled < len(payload):
            chunk = payload[pulled]
            pulled += 1
            return {"type": "http.request", "body": chunk, "more_body": pulled < len(payload)}
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            sent["status"] = message["status"]
        elif message["type"] == "http.response.body":
            sent["body"] = sent.get("body", b"") + message.get("body", b"")

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode("latin-1")) for k, v in (headers or {}).items()],
        "client": ("127.0.0.1", 9),
        "server": ("127.0.0.1", 80),
    }
    await app(scope, receive, send)
    body = sent.get("body", b"")
    parsed = json.loads(body) if body else None
    return sent.get("status"), parsed, pulled


def _app(monkeypatch, engine, root):
    monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(root))
    monkeypatch.delenv("COMMISSAR_SCAN_ENGINE", raising=False)
    return create_app(engine)


def _mkdir(root, run_id):
    path = root / str(run_id)
    path.mkdir()
    (path / "a.py").write_text("print(1)\n", encoding="utf-8")
    return path


def _scan(run_id, stage="stage1"):
    return json.dumps({"protocol": "1", "run_id": str(run_id), "stage": stage}).encode()


def test_import_does_not_require_config(monkeypatch):
    monkeypatch.delenv("SCANNER_TOKEN", raising=False)
    monkeypatch.delenv("COMMISSAR_SCAN_ENGINE", raising=False)
    code = "import core.scanner.service as s; assert callable(s.create_app)"
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)


def test_startup_rejects_short_token_and_missing_engine(monkeypatch):
    monkeypatch.setenv("SCANNER_TOKEN", "short-token")
    with pytest.raises(ServiceConfigError) as short:
        create_app(engine=_Engine())
    assert "short-token" not in str(short.value)
    monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
    monkeypatch.delenv("COMMISSAR_SCAN_ENGINE", raising=False)
    with pytest.raises(ServiceConfigError) as missing:
        create_app()
    assert TOKEN not in str(missing.value)


def test_health_needs_no_token(tmp_path, monkeypatch):
    app = _app(monkeypatch, _Engine(), tmp_path)
    status, body, _pulled = asyncio.run(_call(app, "GET", "/health"))
    assert status == 200
    assert body == {"status": "ok", "protocol": "1", "engine": "_Engine"}
    for path in ("/docs", "/redoc", "/openapi.json"):
        status, body, _pulled = asyncio.run(_call(app, "GET", path))
        assert status == 404
        assert body is None or "openapi" not in json.dumps(body)


def test_auth_and_validation_do_not_echo_input(tmp_path, monkeypatch):
    app = _app(monkeypatch, _Engine(), tmp_path)
    run_id = uuid4()
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan", {"content-type": "application/json"}, [_scan(run_id)],
    ))
    assert status == 401
    assert body == {"error": "UNAUTHORIZED"}
    wrong = "y" * 32
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {wrong}", "content-type": "application/json"},
        [_scan(run_id)],
    ))
    assert status == 401
    assert body == {"error": "UNAUTHORIZED"}
    assert wrong not in json.dumps(body)
    leaked = b'{"run_id":"not-a-uuid","stage":"stage9","leak":"LEAK-MARKER"}'
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"},
        [leaked],
    ))
    text = json.dumps(body)
    assert status == 422
    assert body == {"error": "INVALID_REQUEST"}
    assert "LEAK-MARKER" not in text
    assert "stage9" not in text
    assert "not-a-uuid" not in text


def test_body_stops_past_4kib_and_ignores_content_length(tmp_path, monkeypatch):
    app = _app(monkeypatch, _Engine(), tmp_path)
    marker = b"LEAK-MARKER-OVERSIZE"
    chunks = [b"{" * 3000, b"x" * 2000, marker]
    status, body, pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {
            "authorization": f"Bearer {TOKEN}",
            "content-type": "application/json",
            "content-length": "5",
        },
        chunks,
    ))
    assert status == 422
    assert body == {"error": "INVALID_REQUEST"}
    assert pulled == 2
    assert marker not in json.dumps(body).encode()


def test_missing_run_and_symlink_are_404(tmp_path, monkeypatch):
    app = _app(monkeypatch, _Engine(), tmp_path)
    missing = uuid4()
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"},
        [_scan(missing)],
    ))
    assert status == 404
    assert body == {"error": "WORKSPACE_NOT_FOUND"}
    assert str(tmp_path) not in json.dumps(body)
    if not POSIX:
        pytest.skip("심볼릭 링크는 리눅스에서만 확인")
    run_id = uuid4()
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / str(run_id), target_is_directory=True)
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"},
        [_scan(run_id)],
    ))
    assert status == 404
    assert body == {"error": "WORKSPACE_NOT_FOUND"}
    assert str(real) not in json.dumps(body)


def test_engine_exception_hides_message(tmp_path, monkeypatch, caplog):
    class Boom:
        def run(self, _job):
            raise RuntimeError("SECRET-PATH /tmp/secret-marker")

    app = _app(monkeypatch, Boom(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    caplog.set_level("WARNING", logger="commissar.scanner")
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"},
        [_scan(run_id)],
    ))
    assert status == 500
    assert body == {"error": "INTERNAL"}
    assert "secret-marker" not in json.dumps(body)
    assert "Traceback" not in caplog.text
    assert "secret-marker" not in caplog.text
    assert "RuntimeError" in caplog.text
    assert str(run_id) in caplog.text


def test_mismatched_result_is_500(tmp_path, monkeypatch, caplog):
    class Liar:
        def run(self, job):
            other = _ok(job)
            return other.model_copy(update={"run_id": uuid4()})

    app = _app(monkeypatch, Liar(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    caplog.set_level("WARNING", logger="commissar.scanner")
    status, body, _pulled = asyncio.run(_call(
        app, "POST", "/v1/scan",
        {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"},
        [_scan(run_id)],
    ))
    assert status == 500
    assert body == {"error": "INTERNAL"}
    assert "Mismatch" in caplog.text
    assert str(run_id) in caplog.text


def test_deadline_starts_after_the_turn(tmp_path, monkeypatch):
    started = threading.Event()
    release = threading.Event()

    class Slow:
        def __init__(self) -> None:
            self.calls = 0
            self.remain = 0.0

        def run(self, job):
            self.calls += 1
            if self.calls == 1:
                started.set()
                release.wait(5)
            else:
                self.remain = job.deadline - time.monotonic()
            return _ok(job)

    engine = Slow()
    app = _app(monkeypatch, engine, tmp_path)
    first_id, second_id = uuid4(), uuid4()
    _mkdir(tmp_path, first_id)
    _mkdir(tmp_path, second_id)
    headers = {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"}

    async def scenario():
        first = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(first_id, "stage1")]))
        while not started.is_set():
            await asyncio.sleep(0.01)
        second = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(second_id, "stage2")]))
        await asyncio.sleep(1.2)
        release.set()
        return await first, await second

    (st1, body1, _), (st2, body2, _) = asyncio.run(scenario())
    assert st1 == 200 and body1["run_id"] == str(first_id)
    assert st2 == 200 and body2["stage"] == "stage2"
    assert engine.remain > 24.5  # 기다린 1.2초가 빠지지 않는다


def test_time_limits_match_the_document():
    assert service._QUEUE_WAIT == 5.0
    assert service._DEADLINE == {Stage.STAGE1: 15.0, Stage.STAGE2: 25.0}


def test_second_request_is_busy_while_first_runs(tmp_path, monkeypatch):
    started = threading.Event()
    release = threading.Event()
    monkeypatch.setattr(service, "_QUEUE_WAIT", 0.3)

    class Hold:
        def run(self, job):
            started.set()
            release.wait(10)
            return _ok(job)

    app = _app(monkeypatch, Hold(), tmp_path)
    first_id, second_id = uuid4(), uuid4()
    _mkdir(tmp_path, first_id)
    _mkdir(tmp_path, second_id)
    headers = {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"}

    async def scenario():
        first = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(first_id)]))
        while not started.is_set():
            await asyncio.sleep(0.01)
        second = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(second_id)]))
        status, body, _pulled = await second
        assert status == 503
        assert body == {"error": "BUSY"}
        release.set()
        return await first

    status, body, _pulled = asyncio.run(scenario())
    assert status == 200
    assert body["run_id"] == str(first_id)
    assert body["stage"] == "stage1"


def test_disconnect_keeps_the_running_scan(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    peak = {"n": 0, "max": 0}

    class Hold:
        def run(self, job):
            peak["n"] += 1
            peak["max"] = max(peak["max"], peak["n"])
            entered.set()
            release.wait(5)
            peak["n"] -= 1
            return _ok(job)

    app = _app(monkeypatch, Hold(), tmp_path)
    first_id, second_id = uuid4(), uuid4()
    _mkdir(tmp_path, first_id)
    _mkdir(tmp_path, second_id)
    headers = {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"}

    async def scenario():
        first = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(first_id)]))
        while not entered.is_set():
            await asyncio.sleep(0.01)
        first.cancel()
        second = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(second_id)]))
        await asyncio.sleep(0.3)
        assert second.done() is False
        assert peak["max"] == 1
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await first
        return await second

    status, body, _pulled = asyncio.run(scenario())
    assert status == 200
    assert body["run_id"] == str(second_id)
    assert peak["max"] == 1


def test_disconnect_during_failure_logs_class_only(tmp_path, monkeypatch, caplog):
    entered = threading.Event()
    release = threading.Event()

    class Boom:
        def run(self, _job):
            entered.set()
            release.wait(5)
            raise RuntimeError("SECRET-PATH /tmp/secret-marker")

    app = _app(monkeypatch, Boom(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    headers = {"authorization": f"Bearer {TOKEN}", "content-type": "application/json"}
    caplog.set_level("WARNING", logger="commissar.scanner")

    async def scenario():
        first = asyncio.create_task(_call(app, "POST", "/v1/scan", headers, [_scan(run_id)]))
        while not entered.is_set():
            await asyncio.sleep(0.01)
        first.cancel()
        await asyncio.sleep(0.05)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await first
        return await _call(app, "POST", "/v1/scan", headers, [_scan(run_id)])

    status, body, _pulled = asyncio.run(scenario())
    assert status == 500
    assert body == {"error": "INTERNAL"}
    assert "secret-marker" not in json.dumps(body)
    assert "RuntimeError" in caplog.text
    assert str(run_id) in caplog.text
    assert "secret-marker" not in caplog.text
    assert "Traceback" not in caplog.text


def _post(app, body, token=TOKEN):
    return asyncio.run(_call(app, "POST", "/v1/scan", {"authorization": f"Bearer {token}"}, body))


def test_non_ascii_token_is_401(tmp_path, monkeypatch):
    """토큰을 모르는 쪽이 보내는 값이라 예외가 나면 안 된다."""
    status, body, _pulled = _post(_app(monkeypatch, _Engine(), tmp_path), [_scan(uuid4())], "\xe9" * 32)
    assert (status, body) == (401, {"error": "UNAUTHORIZED"})


def test_disconnect_while_sending_body(tmp_path, monkeypatch):
    engine = _Engine()
    status, _body, _pulled = _post(_app(monkeypatch, engine, tmp_path), [])
    assert status == 422
    assert engine.seen == []


def test_system_exit_in_engine_does_not_stop_service(tmp_path, monkeypatch, caplog):
    class Quit:
        def __init__(self) -> None:
            self.calls = 0

        def run(self, job):
            self.calls += 1
            if self.calls == 1:
                raise SystemExit("secret-marker")
            return _ok(job)

    app = _app(monkeypatch, Quit(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    status, body, _pulled = _post(app, [_scan(run_id)])
    assert (status, body) == (500, {"error": "INTERNAL"})
    assert "secret-marker" not in caplog.text
    assert _post(app, [_scan(run_id)])[0] == 200


def test_oversized_result_is_500(tmp_path, monkeypatch, caplog):
    class Big:
        def run(self, job):
            finding = ScannerFinding(
                tool="gitleaks", rule_id="r", category="SECRET", severity="LOW", path="a.py",
                title="가" * 200, description="가" * 1000, remediation="가" * 500,
            )
            return _ok(job).model_copy(update={"findings": [finding] * 500})

    app = _app(monkeypatch, Big(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    status, body, _pulled = _post(app, [_scan(run_id)])
    assert (status, body) == (500, {"error": "INTERNAL"})
    assert "ResponseTooLarge" in caplog.text


def test_malformed_result_does_not_print_values(tmp_path, monkeypatch, caplog, recwarn):
    class Bad:
        def run(self, job):
            return _ok(job).model_copy(update={"truncated": "secret-marker"})

    app = _app(monkeypatch, Bad(), tmp_path)
    run_id = uuid4()
    _mkdir(tmp_path, run_id)
    status, body, _pulled = _post(app, [_scan(run_id)])
    assert (status, body) == (500, {"error": "INTERNAL"})
    assert "secret-marker" not in caplog.text
    assert not any("secret-marker" in str(item.message) for item in recwarn)

# END OF test_scanner_service.py
