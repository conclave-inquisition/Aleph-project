"""Outbox Track 2. DB 없음. 가짜 conn 과 가짜 post_shuffle."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from core.app import outbox_worker as w

NOW = datetime(2026, 12, 30, 4, 0, tzinfo=timezone.utc)
DISCORD_ID = "1" * 17


class _Map:
    def get(self, username):
        if username == "dev01":
            return DISCORD_ID
        return None


class _Savepoint:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        self.conn.depth += 1
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.conn.depth -= 1
        if exc_type is not None:
            self.conn.aborted = False  # ROLLBACK TO SAVEPOINT: 바깥 트랜잭션은 계속 쓸 수 있다
        return False


class _Conn:
    """PostgreSQL 처럼 savepoint 밖에서 쿼리가 실패하면 트랜잭션 전체가 aborted 가 된다."""

    def __init__(self, rows, findings=None, fail_findings=False):
        self.rows = rows
        self.findings = findings or []
        self.fail_findings = fail_findings
        self.finding_queries = []
        self.queries = []
        self.depth = 0
        self.aborted = False

    def transaction(self):
        return _Savepoint(self)

    def _check(self):
        if self.aborted:
            raise RuntimeError("current transaction is aborted")

    async def fetch(self, sql, *args):
        self._check()
        if "FROM findings" in sql:
            self.finding_queries.append(args[0] if args else None)
            if self.fail_findings:
                self.aborted = True
                raise RuntimeError("db")
            return self.findings
        if "delivered_at" in sql:
            return []
        return self.rows

    async def fetchval(self, sql, *args):
        self._check()
        return NOW

    async def execute(self, sql, *args):
        self._check()
        self.queries.append(sql)


def _row(decision="BLOCK", minutes_ago=0, run_id=None, actor="dev01"):
    return {
        "delivery_id": uuid4(),
        "target_system": "SHUFFLE",
        "target_workflow": "Commissar-Alert",
        "attempt_count": 0,
        "audit_event_id": uuid4(),
        "correlation_id": None,
        "event_source": "commissar-core",
        "event_category": "POLICY_DECISION",
        "event_type": "codegate.decision.block",
        "severity": "HIGH",
        "repository_full_name": "owner/repo",
        "run_id": run_id or uuid4(),
        "finding_id": None,
        "actor_id": actor,
        "message": "[BLOCK] owner/repo",
        "attributes": {"decision": decision, "reasons": "SECRET:rule.a", "head_sha": "abcd1234eeee"},
        "occurred_at": NOW - timedelta(minutes=minutes_ago),
    }


def _finding(title="민감 파일 커밋", path="config/.env"):
    return {
        "category": "SECRET", "rule_id": "r", "file_path": path,
        "title": title, "remediation": "커밋에서 빼세요",
    }


async def _drive(monkeypatch, rows, findings=None, fail_findings=False):
    sent = []

    def fake_post(doc, workflow, targeted=None):
        sent.append({"doc": doc, "workflow": workflow, "targeted": targeted})

    monkeypatch.setattr(w, "post_shuffle", fake_post)
    monkeypatch.setattr(w, "discord_map", _Map())
    conn = _Conn(rows, findings, fail_findings)
    done = await w._shuffle(conn)
    return sent, conn, done


def test_block_individual_has_targeted(monkeypatch):
    sent, conn, done = asyncio.run(_drive(monkeypatch, [_row()], [_finding()]))
    assert done == 1
    assert len(sent) == 1
    targeted = sent[0]["targeted"]
    assert targeted is not None
    assert targeted["mapped"] is True
    assert targeted["flags"] == 4
    assert targeted["allowed_mentions"] == {"parse": [], "users": [DISCORD_ID]}
    assert targeted["content"].startswith(f"<@{DISCORD_ID}> 푸시가 차단됐습니다")
    assert "config/.env" in targeted["content"]
    assert "더 막혔습니다" not in targeted["content"]
    assert sent[0]["doc"]["event_source"] == "commissar-core"
    assert sent[0]["workflow"] == "Commissar-Alert"
    assert len(conn.finding_queries) == 1


def test_error_individual_has_no_targeted(monkeypatch):
    sent, conn, done = asyncio.run(_drive(monkeypatch, [_row(decision="ERROR")], [_finding()]))
    assert done == 1
    assert sent[0]["targeted"] is None
    assert conn.finding_queries == []
    assert sent[0]["doc"]["message"] == "[BLOCK] owner/repo"


def test_repeat_summary_names_the_extra_count(monkeypatch):
    older = _row(minutes_ago=12)
    newer = _row(minutes_ago=11)
    sent, conn, done = asyncio.run(_drive(
        monkeypatch, [older, newer], [_finding(title="나중 사유")],
    ))
    assert done == 2
    assert len(sent) == 1
    targeted = sent[0]["targeted"]
    assert targeted is not None
    assert "(같은 사유로 1번 더 막혔습니다)" in targeted["content"]
    assert "나중 사유" in targeted["content"]
    assert conn.finding_queries == [newer["run_id"]]
    assert sent[0]["doc"]["event_type"] == "codegate.alert.summary.repeat"


def test_stale_summary_has_no_targeted(monkeypatch):
    sent, conn, done = asyncio.run(_drive(monkeypatch, [_row(minutes_ago=40)], [_finding()]))
    assert done == 1
    assert sent[0]["targeted"] is None
    assert conn.finding_queries == []
    assert sent[0]["doc"]["event_type"] == "codegate.alert.summary.stale"


def test_findings_failure_still_sends_track1(monkeypatch, caplog):
    sent, conn, done = asyncio.run(_drive(monkeypatch, [_row()], fail_findings=True))
    assert done == 1
    assert sent[0]["targeted"] is None
    assert sent[0]["doc"]["event_source"] == "commissar-core"
    assert any("delivery_status='SUCCESS'" in sql for sql in conn.queries)
    assert "config/.env" not in caplog.text
    assert DISCORD_ID not in caplog.text


def test_post_shuffle_omits_targeted_key_unless_present(monkeypatch):
    captured = []

    class _Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def urlopen(req, timeout=10):
        captured.append(json.loads(req.data.decode()))
        return _Resp()

    monkeypatch.setattr(w.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(w, "SHUFFLE_URL", "http://shuffle.example/hook")
    w.post_shuffle({"a": 1}, "wf")
    w.post_shuffle({"a": 1}, "wf", {"content": "hi", "flags": 4})
    assert "targeted" not in captured[0]
    assert captured[0] == {"workflow": "wf", "event": {"a": 1}}
    assert captured[1]["targeted"] == {"content": "hi", "flags": 4}
    assert captured[1]["event"] == {"a": 1}
# END OF test_outbox_track2.py
