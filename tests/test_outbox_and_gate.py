"""DB 없이 도는 Outbox 워커·gate_cli 단위 시험."""
from __future__ import annotations

import importlib.util
import json
import pathlib
from datetime import datetime, timezone
from uuid import uuid4

from core.app import outbox_worker as w

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _row(attrs):
    return {
        "audit_event_id": uuid4(), "correlation_id": None, "event_source": "commissar-core",
        "event_category": "POLICY_DECISION", "event_type": "codegate.decision.block", "severity": "HIGH",
        "repository_full_name": "owner/repo", "run_id": uuid4(), "finding_id": None, "actor_id": "dev01",
        "message": "[BLOCK] owner/repo@abcd1234", "attributes": attrs,
        "occurred_at": datetime.now(timezone.utc),
    }


def test_envelope_is_flat_for_wazuh():
    doc = w.build_envelope(_row(json.dumps({"decision": "BLOCK", "nested": {"a": 1}, "n": 2, "x": None})))
    assert doc["event_source"] == "commissar-core"
    assert doc["attributes"]["decision"] == "BLOCK"
    assert isinstance(doc["attributes"]["nested"], str)       # 중첩은 문자열로 평탄화
    assert all(not isinstance(v, (dict, list)) for v in doc["attributes"].values())


def test_write_event_appends_one_line_per_event(tmp_path, monkeypatch):
    f = tmp_path / "events.json"
    monkeypatch.setattr(w, "EVENTS_FILE", str(f))
    w.write_event({"a": 1, "msg": "한글"})
    w.write_event({"a": 2})
    lines = f.read_text(encoding="utf-8").splitlines()
    assert [json.loads(l)["a"] for l in lines] == [1, 2]


def _gate():
    p = ROOT / "core" / "gate_cli" / "gate_cli.py"
    spec = importlib.util.spec_from_file_location("gate_cli", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_gate_idempotency_key_changes_per_push_and_pusher():
    g = _gate()
    base = {"GITEA_PUSHER_NAME": "dev01", "GIT_QUARANTINE_PATH": "/r/objects/incoming-AAA"}
    k1 = g.idem_key(base, "7", "refs/heads/main", "a" * 40)
    k2 = g.idem_key({**base, "GIT_QUARANTINE_PATH": "/r/objects/incoming-BBB"}, "7", "refs/heads/main", "a" * 40)
    k3 = g.idem_key({**base, "GITEA_PUSHER_NAME": "admin"}, "7", "refs/heads/main", "a" * 40)
    assert len({k1, k2, k3}) == 3


def test_gate_request_matches_contract(monkeypatch):
    from contracts.models_v1_2_3 import CodeGateRequest
    g = _gate()
    monkeypatch.setattr(g, "commit_meta", lambda c: ("dev01", "msg"))
    monkeypatch.setattr(g, "commit_files", lambda c: ["README.md"])
    env = {"GITEA_REPO_ID": "7", "GITEA_REPO_USER_NAME": "o", "GITEA_REPO_NAME": "r",
           "GITEA_PUSHER_NAME": "dev01", "GITEA_PUSHER_ID": "2"}
    req = g.build_request(env, g.ZERO, "b" * 40, "refs/heads/main", ["b" * 40], ["README.md"])
    CodeGateRequest.model_validate(req)          # extra=forbid 정본 규격 통과


def test_alert_group_key_and_summary():
    t0 = datetime.now(timezone.utc)
    a = _row(json.dumps({"decision": "BLOCK", "reasons": "SECRET:x.y", "head_sha": "a" * 40}))
    b = _row(json.dumps({"decision": "BLOCK", "reasons": "SECRET:x.z", "head_sha": "b" * 40}))
    c = _row(json.dumps({"decision": "BLOCK", "reasons": "TAMPERING:x.w", "head_sha": "c" * 40}))
    a["occurred_at"] = b["occurred_at"] = c["occurred_at"] = t0
    assert w.group_key(a) == w.group_key(b)          # 같은 사람·레포·판정·분류는 한 묶음
    assert w.group_key(a) != w.group_key(c)          # 분류가 다르면 따로 즉시 알림
    s = w.summary_event([a, b, c], "repeat")
    assert s["count"] == 3 and s["summary"] is True
    assert "BLOCK:SECRET 2건" in s["attributes"]["reasons"]
    assert set(s["attributes"]) >= {"decision", "reasons", "head_sha"}   # Shuffle 템플릿 필드 유지
