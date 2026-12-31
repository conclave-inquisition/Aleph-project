"""실제 네트워크와 외부 키 없이 두 공급자의 연결 경로를 검증한다."""
import asyncio
import json
import os
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from contracts.models_v1_2_3 import AIVerdict, Decision, RedactionStatus
from core.app.interfaces import AIAnalyzer
from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from modules.p2a import dual_adapter as api
from modules.p2a import review_demo as demo


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # 테스트 프로세스에는 사용자의 실제 키를 전달하지 않는다.
    for name in api.KEY_NAMES.values():
        monkeypatch.delenv(name, raising=False)
    conn = Mock()
    monkeypatch.setattr(api.http.client, "HTTPSConnection", conn)
    return conn


def envelope(provider, verdict="UNCERTAIN", reason="NEED_SHARED_FUNCTION"):
    """각 공급자 응답을 정상 응답과 같은 모양으로 만든다."""
    content = json.dumps({"verdict": verdict, "reason": reason})
    if provider == "groq":
        obj = {"choices": [{"finish_reason": "stop", "message": {"content": content}}]}
    else:
        obj = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text":content}]}}]}
    return json.dumps(obj).encode()


@pytest.mark.parametrize("case,expected,n", [("05", "PASS", 1), ("06", "REVIEW", 2)])
def test_default_is_offline(case, expected, n, offline, monkeypatch, capsys):
    for name in api.KEY_NAMES.values():
        monkeypatch.setenv(name, uuid4().hex)
    assert asyncio.run(demo.run(case, False)) == 0
    out = capsys.readouterr().out
    assert expected in out and out.count("MOCK") == n
    offline.assert_not_called()


def test_independent_requests(monkeypatch, offline, capsys):
    # 서로 다른 임시 표식으로 각 요청의 인증 헤더가 분리됐는지 확인한다.
    markers = [uuid4().hex for _ in range(2)]
    for name, marker in zip(api.KEY_NAMES.values(), markers):
        monkeypatch.setenv(name, marker)
    conn = offline.return_value
    conn.getresponse.return_value.status = 200
    conn.getresponse.return_value.read.side_effect = [envelope("groq"), envelope("gemini")]
    assert asyncio.run(demo.run("06", True)) == 0
    assert [c.args[0] for c in offline.call_args_list] == ["api.groq.com", "generativelanguage.googleapis.com"]
    assert conn.request.call_count == 2
    out = capsys.readouterr().out
    assert out.count("LIVE") == 2 and "REVIEW" in out
    for i, call in enumerate(conn.request.call_args_list):
        body, headers = call.kwargs["body"].decode(), call.kwargs["headers"]
        assert markers[i] in str(headers) and markers[1-i] not in str(headers)
        assert all(x not in body + call.args[1] + out for x in markers)
        assert "shared_format_label" in body and "repository_full_name" not in body
        assert "run_id" not in body and "qa-dummy" not in body
        assert "Authorization" in headers if i == 0 else "x-goog-api-key" in headers


@pytest.mark.parametrize("status,code", [(401,"AUTH"),(403,"AUTH"),(429,"LIMIT"),(503,"SERVICE"),(302,"REQUEST")])
def test_http_failure(status, code, offline, monkeypatch, capsys):
    marker = uuid4().hex
    monkeypatch.setenv("GROQ_API_KEY", marker)
    conn = offline.return_value
    conn.getresponse.return_value.status = status
    assert asyncio.run(demo.run("06", True)) == 1
    out = capsys.readouterr().out
    assert "DEGRADED" in out and "REVIEW" in out and api.ERRORS[code] in out
    assert marker not in out and conn.request.call_count == 1
    conn.getresponse.return_value.read.assert_not_called()


def test_timeout_no_leak(monkeypatch, capsys):
    marker = uuid4().hex
    monkeypatch.setattr(api, "_post", Mock(side_effect=TimeoutError(marker)))
    assert asyncio.run(demo.run("06", True)) == 1
    out = capsys.readouterr().out
    assert marker not in out and "시간 초과" in out and "REVIEW" in out


def test_malformed_retry(monkeypatch):
    fake = Mock(side_effect=[b'{}', envelope("groq")])
    monkeypatch.setattr(api, "_post", fake)
    res = asyncio.run(api.ask("groq", "06", live=True))
    assert res.opinion.verdict == "UNCERTAIN" and fake.call_count == 2


def test_invalid_decision_twice(monkeypatch):
    fake = Mock(return_value=envelope("gemini", "PASS", "WORDING_ONLY"))
    monkeypatch.setattr(api, "_post", fake)
    res = asyncio.run(api.ask("gemini", "06", live=True))
    assert res.error == "FORMAT" and fake.call_count == 2


def test_disagreement_forces_review(monkeypatch):
    answers = [envelope("groq"), envelope("gemini", "FALSE_POSITIVE", "WORDING_ONLY")]
    monkeypatch.setattr(api, "_post", Mock(side_effect=answers))
    ctx, static = demo.load_case("05")
    analyzer = demo.SyntheticAnalyzer("05", live=True)
    assert isinstance(analyzer, AIAnalyzer)
    result = asyncio.run(analyzer.analyze(ctx, static.findings))
    assert result.results[-1].model_provider == "local" and not result.new_findings
    assert all(a.run_id == ctx.run_id and a.finding_id == static.findings[0].finding_id
               for a in result.results)
    decision = asyncio.run(RuleBasedDecisionEngine().decide(
        ctx, static.findings, static.executions, result.results))
    assert decision.decision == Decision.REVIEW


@pytest.mark.parametrize("change", ["evidence", "run", "description", "empty"])
def test_reject_unknown_or_restricted(change, monkeypatch):
    ctx, static = demo.load_case("06")
    if change == "evidence":
        static.findings[0].evidences[0].redaction_status = RedactionStatus.RESTRICTED
    elif change == "run":
        static.findings[0].run_id = uuid4()
    elif change == "description":
        static.findings[0].description = uuid4().hex
    else:
        static.findings.clear()
    sent = AsyncMock()
    monkeypatch.setattr(demo, "ask", sent)
    result = asyncio.run(demo.SyntheticAnalyzer(live=True).analyze(ctx, static.findings))
    sent.assert_not_awaited()
    assert result.results[0].verdict == AIVerdict.UNCERTAIN
    assert result.results[0].execution_mode == "DEGRADED"


def test_second_service_failure(monkeypatch, capsys):
    fake = Mock(side_effect=[envelope("groq"), api.ServiceFailure("LIMIT")])
    monkeypatch.setattr(api, "_post", fake)
    assert asyncio.run(demo.run("06", True)) == 1
    text = capsys.readouterr().out
    assert "groq | LIVE" in text and "gemini | DEGRADED" in text and "REVIEW" in text


def test_hidden_keys_removed(monkeypatch, capsys):
    monkeypatch.setattr(demo.sys, "argv", ["review_demo", "--live"])
    monkeypatch.setattr(demo.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "YES")
    markers = [uuid4().hex, uuid4().hex]
    monkeypatch.setattr(demo, "getpass", Mock(side_effect=markers))
    monkeypatch.setattr(api, "_post", Mock(side_effect=[envelope("groq"),envelope("gemini")]))
    assert demo.main() == 0
    assert all(name not in os.environ for name in api.KEY_NAMES.values())
    output = capsys.readouterr().out
    assert all(marker not in output for marker in markers)


def test_cancel(monkeypatch, offline):
    monkeypatch.setattr(demo.sys, "argv", ["review_demo", "--live"])
    monkeypatch.setattr(demo.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert demo.main() == 0
    offline.assert_not_called()
