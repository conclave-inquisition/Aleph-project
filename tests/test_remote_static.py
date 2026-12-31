"""스캐너 흐름. 시험용 엔진을 127.0.0.1 에 띄우고 판정까지 확인한다."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import (
    CodeGateRequest,
    Decision,
    ExecutionStatus,
    FindingBundle,
    FindingCategory,
    Severity,
)
from core.app import main
from core.app.hard_block import is_hard_block
from core.app.interfaces import AIAnalysisOutput, StaticAnalysisResult
from core.app.main import S
from core.app.plugins.ai_stub import StubAIAnalyzer
from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from core.app.plugins.remote_static import RemoteStaticAnalyzer
from core.scanner.service import create_app
from core.scanner.smoke_engine import SmokeEngine

TOKEN = "k" * 32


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
        "tracking": {"idempotency_key": "test:remote-static"},
        "github_native_security": {"enabled": False},
    })


def _bundle(category, severity) -> FindingBundle:
    return FindingBundle(
        run_id=uuid4(), repository_full_name="example-owner/qa-dummy", fingerprint="sha256:abc",
        rule_id="rule.x", analyzer_name="gitleaks", category=category, severity=severity,
        title="t", description="d", observed_at=datetime.now(timezone.utc),  # noqa: UP017
    )


class _Conn:
    def transaction(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc) -> bool:
        return False

    async def execute(self, *_args, **_kwargs) -> str:
        return "OK"

    async def fetchval(self, *_args, **_kwargs):
        return uuid4()


class _Pool:
    def acquire(self):
        return _Conn()


class _AI:
    def __init__(self) -> None:
        self.calls = 0
        self._inner = StubAIAnalyzer()

    async def analyze(self, ctx, findings) -> AIAnalysisOutput:
        self.calls += 1
        return await self._inner.analyze(ctx, findings)


class _Decision:
    def __init__(self) -> None:
        self.decision = None
        self._inner = RuleBasedDecisionEngine()

    async def decide(self, ctx, findings, executions, ai_results):
        outcome = await self._inner.decide(ctx, findings, executions, ai_results)
        self.decision = outcome.decision
        return outcome


class _Static:
    def __init__(self, inner) -> None:
        self.inner = inner
        self.result = None

    async def analyze(self, ctx):
        self.result = await self.inner.analyze(ctx)
        return self.result


async def _bridge(app, reader, writer, seen):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = await reader.read(4096)
            if not chunk:
                return
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
        method, path = lines[0].split(" ")[:2]
        headers = []
        length = 0
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key, value = key.strip().lower(), value.strip()
            headers.append((key.encode("latin-1"), value.encode("latin-1")))
            if key == "content-length":
                length = int(value)
        while len(rest) < length:
            rest += await reader.read(length - len(rest))
        body = rest[:length]
        try:
            seen.append(json.loads(body.decode()).get("stage"))
        except ValueError:
            seen.append("bad")
        sent = {"status": 500, "body": b""}
        state = {"n": 0}

        async def receive():
            state["n"] += 1
            if state["n"] == 1:
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            if message["type"] == "http.response.start":
                sent["status"] = message["status"]
            elif message["type"] == "http.response.body":
                sent["body"] += message.get("body") or b""

        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
            "query_string": b"", "headers": headers, "client": ("127.0.0.1", 9),
            "server": ("127.0.0.1", 80),
        }
        await app(scope, receive, send)
        payload = sent["body"]
        writer.write(
            f"HTTP/1.1 {sent['status']} OK\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        await writer.drain()
    finally:
        writer.close()


async def _listen(app, seen):
    async def handle(reader, writer):
        await _bridge(app, reader, writer, seen)

    return await asyncio.start_server(handle, "127.0.0.1", 0)


def test_hard_block_table_and_default_plugin():
    assert is_hard_block(_bundle(FindingCategory.SECRET, Severity.LOW))
    assert is_hard_block(_bundle(FindingCategory.MALWARE, Severity.HIGH))
    assert is_hard_block(_bundle(FindingCategory.MALICIOUS_LOGIC, Severity.CRITICAL))
    assert is_hard_block(_bundle(FindingCategory.TAMPERING, Severity.HIGH))
    assert not is_hard_block(_bundle(FindingCategory.MALWARE, Severity.MEDIUM))
    assert not is_hard_block(_bundle(FindingCategory.SAST, Severity.HIGH))
    assert not is_hard_block(_bundle(FindingCategory.SAST, Severity.MEDIUM))
    assert main.CORE_VERSION == "0.4"
    assert main.PLUGIN_STATIC.endswith(":StubStaticAnalyzer")
    assert main.PLUGIN_AI.endswith(":StubAIAnalyzer")


def test_stage1_failure_skips_stage2_and_ai(tmp_path, monkeypatch):
    async def dead(scope, receive, send):
        if scope["type"] != "http":
            return
        while True:
            message = await receive()
            if not message.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 500, "headers": []})
        await send({"type": "http.response.body", "body": b'{"error":"LEAK-MARKER"}'})

    seen: list[str] = []

    async def scenario():
        server = await _listen(dead, seen)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setenv("COMMISSAR_SCANNER_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
        try:
            return await _decide(monkeypatch, tmp_path, "print(1)\n")
        finally:
            server.close()
            await server.wait_closed()

    decision, ai_calls, static = asyncio.run(scenario())
    assert seen == ["stage1"]
    assert ai_calls == 0
    assert decision == Decision.ERROR
    skipped = [item for item in static.executions if item.execution_status == ExecutionStatus.SKIPPED]
    assert {item.analyzer_name for item in skipped} == {"semgrep", "ruff"}
    assert all(item.required is False for item in skipped)


@pytest.mark.parametrize("text,stages,decision,ai_calls", [
    ("print(1)\n", ["stage1", "stage2"], Decision.PASS, 1),
    ("COMMISSAR-SMOKE-BLOCK\n", ["stage1"], Decision.BLOCK, 0),
    ("COMMISSAR-SMOKE-REVIEW\n", ["stage1", "stage2"], Decision.REVIEW, 1),
    ("COMMISSAR-SMOKE-TIMEOUT\n", ["stage1", "stage2"], Decision.ERROR, 0),
])
def test_smoke_flow(tmp_path, monkeypatch, text, stages, decision, ai_calls):
    seen: list[str] = []

    async def scenario():
        monkeypatch.setenv("SCANNER_TOKEN", TOKEN)
        monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
        app = create_app(SmokeEngine())
        server = await _listen(app, seen)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setenv("COMMISSAR_SCANNER_URL", f"http://127.0.0.1:{port}")
        try:
            return await _decide(monkeypatch, tmp_path, text)
        finally:
            server.close()
            await server.wait_closed()

    got, calls, static = asyncio.run(scenario())
    assert seen == stages
    assert calls == ai_calls
    assert got == decision
    if decision == Decision.BLOCK:
        assert any(is_hard_block(item) for item in static.findings)
        assert all(item.run_id == static.findings[0].run_id for item in static.findings)
        assert {item.analyzer_name for item in static.executions if not item.required} == {"semgrep", "ruff"}
    if text.startswith("print"):
        assert static.findings == []
        assert all(item.execution_status == ExecutionStatus.COMPLETED for item in static.executions)


def test_no_execution_record_means_no_ai(tmp_path, monkeypatch):
    """검사했다는 기록이 하나도 없으면 비밀값이 없다고 볼 수 없다. AI 로 보내지 않는다."""
    class Empty:
        async def analyze(self, _ctx):
            return StaticAnalysisResult()

    ai = _AI()
    decision = _Decision()
    monkeypatch.setattr(S, "static", Empty(), raising=False)
    monkeypatch.setattr(S, "ai", ai, raising=False)
    monkeypatch.setattr(S, "decision", decision, raising=False)
    monkeypatch.setattr(S, "pool", _Pool(), raising=False)
    asyncio.run(main.process_run(_request(), uuid4()))
    assert ai.calls == 0
    assert decision.decision == Decision.ERROR


async def _decide(monkeypatch, root, text):
    run_id = uuid4()
    folder = root / str(run_id)
    folder.mkdir()
    (folder / "a.py").write_text(text, encoding="utf-8")
    ai = _AI()
    decision = _Decision()
    static = _Static(RemoteStaticAnalyzer())
    # monkeypatch 로 넣어야 시험이 끝난 뒤 다른 시험에 남지 않는다
    monkeypatch.setattr(S, "static", static, raising=False)
    monkeypatch.setattr(S, "ai", ai, raising=False)
    monkeypatch.setattr(S, "decision", decision, raising=False)
    monkeypatch.setattr(S, "pool", _Pool(), raising=False)
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(root))
    await main.process_run(_request(), run_id, folder)
    return decision.decision, ai.calls, static.result

# END OF test_remote_static.py
