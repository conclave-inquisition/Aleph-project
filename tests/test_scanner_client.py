"""스캐너 호출기. 127.0.0.1 의 빈 포트에 진짜 HTTP 서버를 띄운다. DB 없음."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import CodeGateRequest
from core.app.interfaces import ScanContext
from core.app.prescan import fingerprint
from core.app.scanner_client import ScannerClient
from core.scanner.protocol import MAX_RESPONSE_BYTES, Stage

TOKEN = "t" * 32
POSIX = os.name == "posix"


def _request() -> CodeGateRequest:
    return CodeGateRequest.model_validate({
        "trigger": {"event_type": "PUSH"},
        "repository": {"scm_provider": "GITEA", "repository_id": "1", "owner": "example-owner",
                       "name": "qa-dummy", "visibility": "PRIVATE"},
        "revision": {"head_sha": "ab" * 20, "source_ref": "refs/heads/main", "changed_files": ["a.py"]},
        "initiator": {"username": "dev01", "actor_type": "HUMAN"},
        "execution": {"ci_provider": "GITEA_HOOK", "pipeline_id": "pre-receive", "ci_run_id": "run1",
                      "runner_type": "SELF_HOSTED"},
        "gate": {"gate_stage": "PRE_MERGE"},
        "authentication": {"auth_provider": "GITEA", "auth_method": "NONE"},
        "requested_at": "2026-12-31T00:00:00+00:00",
        "tracking": {"idempotency_key": "test:scanner-client"},
        "github_native_security": {"enabled": False},
    })


def _ctx(tmp_path, files=None):
    folder = tmp_path / "ws"
    folder.mkdir()
    for name, text in (files or {"a.py": "x"}).items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    ctx = ScanContext(request=_request(), run_id=uuid4(), workspace=folder)
    return ctx, folder


def _tools(stage):
    names = ("gitleaks", "filetype") if stage == "stage1" else ("semgrep", "ruff")
    return [{"name": name, "status": "COMPLETED", "exit_code": 0, "duration_ms": 0, "findings_count": 0}
            for name in names]


def _scan_body(ctx, stage="stage1", files=("a.py",), findings=None, tools=None, run_id=None):
    return json.dumps({
        "protocol": "1",
        "run_id": str(run_id or ctx.run_id),
        "stage": stage,
        "tools": tools if tools is not None else _tools(stage),
        "findings": findings or [],
        "analyzed": list(files),
        "not_analyzed": [],
    }).encode()


def _read_request(conn):
    conn.settimeout(2)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0") or "0")
    while len(rest) < length:
        chunk = conn.recv(length - len(rest))
        if not chunk:
            break
        rest += chunk
    return lines[0] if lines else "", headers, rest[:length]


def _reply(status, reason, body: bytes) -> bytes:
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n").encode() + body


class _Server:
    def __init__(self, handler):
        self.handler = handler
        self.paths: list[str] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._loop, name="test-accept", daemon=True)
        self._accept.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._wrap, args=(conn,), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _wrap(self, conn):
        try:
            self.handler(conn, self)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._accept.join(2)
        for thread in self.threads:
            thread.join(2)


def _client(monkeypatch, port, timeout=2.0):
    monkeypatch.setenv("COMMISSAR_SCANNER_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
    return ScannerClient(timeout=timeout)


def _run(ctx, client, stage=Stage.STAGE1):
    return asyncio.run(client.run_stage(ctx, stage))


def _assert_fail(result, code, status="FAILED"):
    assert result.findings == []
    assert result.executions
    assert {item.error_code for item in result.executions} == {code}
    assert {item.execution_status.value for item in result.executions} == {status}
    assert all(item.required and item.output_ref is None and item.error_message is None for item in result.executions)


def _scanner_threads():
    return [item for item in threading.enumerate() if item.name.startswith("scanner-") and item.is_alive()]


def test_workspace_and_config_failures(tmp_path, monkeypatch):
    monkeypatch.delenv("COMMISSAR_SCANNER_URL", raising=False)
    monkeypatch.delenv("SCANNER_TOKEN", raising=False)
    ctx, _folder = _ctx(tmp_path)
    missing = ScanContext(request=ctx.request, run_id=ctx.run_id, workspace=None)
    _assert_fail(_run(missing, ScannerClient(timeout=1)), "P1_WORKSPACE_UNAVAILABLE")
    gone = ScanContext(request=ctx.request, run_id=ctx.run_id, workspace=tmp_path / "missing")
    _assert_fail(_run(gone, ScannerClient(timeout=1)), "P1_WORKSPACE_UNAVAILABLE")
    _assert_fail(_run(ctx, ScannerClient(timeout=1)), "P1_SCANNER_NOT_CONFIGURED")
    monkeypatch.setenv("COMMISSAR_SCANNER_URL", "http://127.0.0.1:9")
    _assert_fail(_run(ctx, ScannerClient(timeout=1)), "P1_SCANNER_NOT_CONFIGURED")
    monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
    monkeypatch.setenv("COMMISSAR_SCANNER_URL", "not a url")
    _assert_fail(_run(ctx, ScannerClient(timeout=1)), "P1_SCANNER_NOT_CONFIGURED")


def test_unreachable_and_http_status(tmp_path, monkeypatch):
    ctx, _folder = _ctx(tmp_path)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    _assert_fail(_run(ctx, _client(monkeypatch, port, timeout=10)), "P1_SCANNER_UNREACHABLE")

    def handler(conn, server):
        line, _headers, _body = _read_request(conn)
        server.paths.append(line.split(" ")[1])
        if server.paths[-1].endswith("/evil"):
            server.paths.append("FOLLOWED")
            conn.sendall(_reply(200, "OK", b"{}"))
            return
        kind = server.mode
        if kind == "503":
            conn.sendall(_reply(503, "Busy", b'{"error":"BUSY"}'))
        elif kind == "401":
            conn.sendall(_reply(401, "Nope", b'{"error":"UNAUTHORIZED"}'))
        elif kind == "302":
            conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        else:
            conn.sendall(_reply(500, "Err", b'{"error":"LEAK-MARKER"}'))

    server = _Server(handler)
    try:
        client = _client(monkeypatch, server.port)
        server.mode = "503"
        _assert_fail(_run(ctx, client), "P1_SCANNER_BUSY")
        server.mode = "401"
        _assert_fail(_run(ctx, client), "P1_SCANNER_AUTH")
        server.mode = "500"
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        server.mode = "302"
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        assert "FOLLOWED" not in server.paths
        assert all(path == "/v1/scan" for path in server.paths)
    finally:
        server.close()


def test_bad_body_wrong_run_tampering_and_coverage(tmp_path, monkeypatch, caplog):
    ctx, folder = _ctx(tmp_path, {"a.py": "x", "sub/b.py": "y"})
    files = ["a.py", "sub/b.py"]

    def handler(conn, server):
        _line, _headers, _body = _read_request(conn)
        conn.sendall(_reply(200, "OK", server.body))

    server = _Server(handler)
    try:
        client = _client(monkeypatch, server.port)
        caplog.set_level("WARNING", logger="commissar.scanner.client")
        server.body = b'{"protocol":"1","leak":"LEAK-MARKER"}'
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        assert "LEAK-MARKER" not in caplog.text
        assert TOKEN not in caplog.text
        assert str(folder) not in caplog.text
        server.body = _scan_body(ctx, files=files, run_id=uuid4())
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        server.body = _scan_body(ctx, files=files, tools=_tools("stage1")[:1])
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        tampered = [{
            "tool": "gitleaks", "rule_id": "rule.x", "category": "TAMPERING", "severity": "HIGH",
            "title": "t", "description": "LEAK-MARKER", "path": "a.py",
        }]
        server.body = _scan_body(ctx, files=files, findings=tampered)
        _assert_fail(_run(ctx, client), "P1_SCANNER_BAD_RESPONSE")
        assert "LEAK-MARKER" not in caplog.text
        server.body = _scan_body(ctx, files=["a.py"])
        _assert_fail(_run(ctx, client), "P1_COVERAGE_MISMATCH")
        outside = [{
            "tool": "gitleaks", "rule_id": "rule.x", "category": "SECRET", "severity": "LOW",
            "title": "t", "description": "d", "path": "missing.py",
        }]
        server.body = _scan_body(ctx, files=files, findings=outside)
        _assert_fail(_run(ctx, client), "P1_COVERAGE_MISMATCH")
    finally:
        server.close()


def test_oversize_and_slow_headers_leave_no_thread(tmp_path, monkeypatch):
    ctx, _folder = _ctx(tmp_path)

    def oversize(conn, _server):
        _read_request(conn)
        extra = MAX_RESPONSE_BYTES + 64
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {extra}\r\nConnection: close\r\n\r\n".encode()
        try:
            conn.sendall(head + b"x" * extra)
        except OSError:
            return

    server = _Server(oversize)
    try:
        started = time.monotonic()
        _assert_fail(_run(ctx, _client(monkeypatch, server.port, timeout=3)), "P1_SCANNER_BAD_RESPONSE")
        assert time.monotonic() - started < 3
    finally:
        server.close()
    assert _scanner_threads() == []

    def trickle(conn, _server):
        conn.settimeout(1)
        try:
            _read_request(conn)
        except OSError:
            return
        payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        try:
            for index in range(len(payload)):
                conn.sendall(payload[index:index + 1])
                time.sleep(0.15)
        except OSError:
            return

    server = _Server(trickle)
    try:
        started = time.monotonic()
        _assert_fail(
            _run(ctx, _client(monkeypatch, server.port, timeout=0.4)),
            "P1_SCANNER_TIMEOUT", status="TIMEOUT",
        )
        elapsed = time.monotonic() - started
        assert elapsed < 2.5
    finally:
        server.close()
        assert all(not thread.is_alive() for thread in server.threads)
    time.sleep(0.05)
    assert _scanner_threads() == []


def test_slow_body_is_cut_at_total_time(tmp_path, monkeypatch):
    """헤더는 바로 주고 본문만 한 글자씩 보내는 서버."""
    ctx, _folder = _ctx(tmp_path)

    def trickle(conn, _server):
        _read_request(conn)
        body = _scan_body(ctx)
        try:
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
            for index in range(len(body)):
                conn.sendall(body[index:index + 1])
                time.sleep(0.05)
        except OSError:
            return

    server = _Server(trickle)
    try:
        started = time.monotonic()
        _assert_fail(_run(ctx, _client(monkeypatch, server.port, timeout=0.5)), "P1_SCANNER_TIMEOUT", status="TIMEOUT")
        assert time.monotonic() - started < 3
    finally:
        server.close()
    assert _scanner_threads() == []


def test_cancel_cuts_the_connection(tmp_path, monkeypatch):
    ctx, _folder = _ctx(tmp_path)
    got = threading.Event()
    closed = threading.Event()

    def silent(conn, _server):
        _read_request(conn)
        got.set()
        conn.settimeout(8)
        try:
            if conn.recv(1) == b"":
                closed.set()
        except OSError:
            closed.set()

    server = _Server(silent)
    try:
        client = _client(monkeypatch, server.port, timeout=10)

        async def scenario():
            task = asyncio.create_task(client.run_stage(ctx, Stage.STAGE1))
            while not got.is_set():
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        started = time.monotonic()
        asyncio.run(scenario())
        assert closed.wait(3)
        assert time.monotonic() - started < 5
    finally:
        server.close()
    assert _scanner_threads() == []


@pytest.mark.parametrize("name,value", [
    ("COMMISSAR_SCANNER_URL", "http://scanner:port"),
    ("COMMISSAR_SCANNER_URL", "https://127.0.0.1:9"),
    ("COMMISSAR_SCANNER_URL", "http://user:pw@127.0.0.1:9"),
    ("SCANNER_TOKEN", "t" * 32 + "\r"),
    ("SCANNER_TOKEN", "토" * 32),
])
def test_unusable_settings_are_not_configured(tmp_path, monkeypatch, caplog, name, value):
    ctx, _folder = _ctx(tmp_path)
    client = _client(monkeypatch, 9)
    monkeypatch.setenv(name, value)
    _assert_fail(_run(ctx, client), "P1_SCANNER_NOT_CONFIGURED")
    assert value.strip() not in caplog.text


@pytest.mark.parametrize("change", [
    {"title": "a\x00b"}, {"path": "a\x00.py"}, {"start_line": 2**31}, {"remediation": "\x00"},
])
def test_values_the_db_cannot_store_are_rejected(tmp_path, monkeypatch, change):
    ctx, _folder = _ctx(tmp_path)
    finding = {"tool": "gitleaks", "rule_id": "r", "category": "SAST", "severity": "LOW",
               "title": "t", "description": "d", "path": "a.py", **change}

    def handler(conn, _server):
        _read_request(conn)
        conn.sendall(_reply(200, "OK", _scan_body(ctx, findings=[finding])))

    server = _Server(handler)
    try:
        _assert_fail(_run(ctx, _client(monkeypatch, server.port)), "P1_SCANNER_BAD_RESPONSE")
    finally:
        server.close()


def test_proxy_env_and_core_identity(tmp_path, monkeypatch, caplog):
    ctx, _folder = _ctx(tmp_path)
    finding = {
        "tool": "gitleaks", "rule_id": "rule.secret", "category": "SECRET", "severity": "CRITICAL",
        "title": "제목", "description": "설명", "remediation": "지우세요", "path": "a.py", "start_line": 4,
    }

    def handler(conn, server):
        line, headers, body = _read_request(conn)
        server.paths.append(line.split(" ")[1])
        server.auth_ok = headers.get("authorization") == "Bearer " + TOKEN
        server.saw = json.loads(body.decode())
        conn.sendall(_reply(200, "OK", _scan_body(
            ctx, files=["a.py"], findings=[finding],
            tools=[{**_tools("stage1")[0], "findings_count": 9, "version": "1"}, _tools("stage1")[1]],
        )))

    for name, value in (
        ("http_proxy", "http://127.0.0.1:9"),
        ("HTTP_PROXY", "http://127.0.0.1:9"),
        ("https_proxy", "http://127.0.0.1:9"),
        ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ("all_proxy", "http://127.0.0.1:9"),
        ("ALL_PROXY", "http://127.0.0.1:9"),
    ):
        monkeypatch.setenv(name, value)
    server = _Server(handler)
    try:
        caplog.set_level("WARNING", logger="commissar.scanner.client")
        result = _run(ctx, _client(monkeypatch, server.port))
        assert server.auth_ok is True
        assert server.paths == ["/v1/scan"]
        assert server.saw["run_id"] == str(ctx.run_id)
        assert result.findings and result.findings[0].run_id == ctx.run_id
        assert result.findings[0].repository_full_name == "example-owner/qa-dummy"
        assert result.findings[0].fingerprint == fingerprint("example-owner/qa-dummy", "rule.secret", "a.py", "4")
        assert result.findings[0].file_path == "a.py"
        assert result.findings[0].evidences == []
        assert result.findings[0].start_line == 4
        names = {item.analyzer_name: item for item in result.executions}
        assert names["gitleaks"].findings_count == 1
        assert names["gitleaks"].analyzer_version == "1"
        assert names["gitleaks"].analyzer_category == "SECRET"
        assert names["gitleaks"].output_ref is None
        assert all(item.run_id == ctx.run_id and item.required for item in result.executions)
        assert TOKEN not in caplog.text
        assert str(server.port) not in caplog.text
    finally:
        server.close()


def test_symlink_inside_workspace_fails(tmp_path, monkeypatch):
    if not POSIX:
        pytest.skip("심볼릭 링크는 리눅스에서만 확인")
    ctx, folder = _ctx(tmp_path)
    os.symlink(folder / "a.py", folder / "link.py")
    hits = {"n": 0}

    def handler(conn, _server):
        hits["n"] += 1
        _read_request(conn)
        conn.sendall(_reply(200, "OK", b"{}"))

    server = _Server(handler)
    try:
        _assert_fail(_run(ctx, _client(monkeypatch, server.port)), "P1_WORKSPACE_UNAVAILABLE")
        assert hits["n"] == 0
    finally:
        server.close()


def test_fifo_inside_workspace_fails(tmp_path, monkeypatch):
    if not POSIX:
        pytest.skip("fifo 는 리눅스에서만 확인")
    ctx, folder = _ctx(tmp_path)
    os.mkfifo(folder / "pipe")
    hits = {"n": 0}

    def handler(conn, _server):
        hits["n"] += 1
        _read_request(conn)
        conn.sendall(_reply(200, "OK", b"{}"))

    server = _Server(handler)
    try:
        _assert_fail(_run(ctx, _client(monkeypatch, server.port)), "P1_WORKSPACE_UNAVAILABLE")
        assert hits["n"] == 0
    finally:
        server.close()

# END OF test_scanner_client.py
