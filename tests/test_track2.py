"""Track 2 문구 조립. DB 없음."""
from __future__ import annotations

import json
import re
import logging
import os

from core.app import track2 as t

ID17 = "1" * 17
ID18 = "2" * 18


def _finding(category="SECRET", path="config/.env", title="민감 파일 커밋 (.env / 키 / 인증서)",
             remediation="파일을 커밋에서 제거하고 .gitignore에 등록하세요."):
    return {"category": category, "file_path": path, "title": title, "remediation": remediation, "rule_id": "r"}


def test_map_lookup_is_case_insensitive_and_ignores_bad_ids(tmp_path, caplog):
    bad = "not-a-discord-id"
    path = tmp_path / "discord-map.json"
    path.write_text(json.dumps({
        "Dev01": ID17,
        "dev02": bad,
        "dev03": "123",
        "dev04": "1" * 16,
        "dev05": "1" * 21,
        "dev06": 12345678901234567,
        "": ID18,
    }), encoding="utf-8")
    caplog.set_level(logging.WARNING)
    mapped = t.DiscordMap(str(path))
    assert mapped.get("dev01") == ID17
    assert mapped.get("DEV01") == ID17
    assert mapped.get("  dev01  ") == ID17
    assert mapped.get("dev02") is None
    assert mapped.get("dev06") is None
    assert mapped.get("") is None
    assert mapped.get(None) is None
    assert bad not in caplog.text
    assert ID17 not in caplog.text


def test_map_missing_and_broken_json_do_not_raise(tmp_path, caplog):
    caplog.set_level(logging.WARNING)
    missing = t.DiscordMap(str(tmp_path / "absent.json"))
    assert missing.get("dev01") is None
    assert missing.get("dev01") is None
    assert caplog.text.count("discord-map 을 읽지 못했습니다") == 1

    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    caplog.clear()
    assert t.DiscordMap(str(broken)).get("dev01") is None
    assert "discord-map 형식이 올바르지 않습니다" in caplog.text

    not_object = tmp_path / "list.json"
    not_object.write_text("[1]", encoding="utf-8")
    assert t.DiscordMap(str(not_object)).get("dev01") is None


def test_map_permission_error_is_not_fatal(tmp_path, monkeypatch, caplog):
    path = tmp_path / "map.json"
    path.write_text("{}", encoding="utf-8")
    caplog.set_level(logging.WARNING)

    def deny(_path):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(os, "stat", deny)
    assert t.DiscordMap(str(path)).get("dev01") is None
    assert "denied" not in caplog.text


def test_map_rereads_only_when_mtime_changes(tmp_path):
    path = tmp_path / "discord-map.json"
    path.write_text(json.dumps({"dev01": ID17}), encoding="utf-8")
    mapped = t.DiscordMap(str(path))
    assert mapped.get("dev01") == ID17
    stamp = path.stat().st_mtime_ns
    path.write_text(json.dumps({"dev01": ID18}), encoding="utf-8")
    os.utime(path, ns=(stamp, stamp))
    assert mapped.get("dev01") == ID17
    os.utime(path, ns=(stamp + 1_000_000_000, stamp + 1_000_000_000))
    assert mapped.get("dev01") == ID18


def test_escape_neutralizes_mentions_and_keeps_one_real_mention():
    doc = t.build_targeted(
        actor="@everyone",
        repo="owner/<@&456>",
        head_sha="abcd1234eeee",
        discord_id=ID17,
        findings=[_finding(
            path="@everyone\n<@123>/`x`",
            title="@here <@&456> `cmd`",
            remediation="keep\r\n<@999>`",
        )],
    )
    body = doc["content"].split("\n", 1)[1]
    assert doc["content"].startswith(f"<@{ID17}> 푸시가 차단됐습니다 · 레포 ")
    assert doc["content"].count("<@") == 1
    assert "<@" not in body
    assert "@everyone" not in doc["content"]
    assert "@here" not in doc["content"]
    assert "@\u200beveryone" in body
    assert "@\u200bhere" in body
    assert "＜@\u200b123＞" in body
    assert "＜@\u200b&456＞" in doc["content"]
    assert "`" not in doc["content"]
    assert "'" in body
    assert "\r" not in doc["content"]
    assert doc["allowed_mentions"] == {"parse": [], "users": [ID17]}
    assert doc["mapped"] is True
    assert doc["actor"] == "@\u200beveryone"


def test_unmapped_actor_has_no_mention():
    doc = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234", findings=[_finding()],
    )
    assert doc["content"].startswith("dev01 님(Discord 미등록) 푸시가 차단됐습니다 · 레포 owner/repo · 커밋 abcd1234")
    assert "<@" not in doc["content"]
    assert doc["allowed_mentions"] == {"parse": [], "users": []}
    assert doc["mapped"] is False


def test_bad_discord_id_is_not_mentioned():
    doc = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234",
        discord_id="@everyone", findings=[_finding()],
    )
    assert "Discord 미등록" in doc["content"]
    assert "<@" not in doc["content"]
    assert doc["allowed_mentions"]["users"] == []


def test_uses_title_and_remediation_and_defaults_when_blank():
    filled = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234", discord_id=ID17,
        findings=[_finding()],
    )
    assert "1) [SECRET] config/.env" in filled["content"]
    assert "이유: 민감 파일 커밋 (.env / 키 / 인증서)" in filled["content"]
    assert "고치는 법: 파일을 커밋에서 제거하고 .gitignore에 등록하세요." in filled["content"]

    blank = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234",
        findings=[
            _finding(category="SECRET", title="  ", remediation=""),
            _finding(category="TAMPERING", path="hooks/pre-receive", title=None, remediation=None),
            _finding(category="SAST", path="src/a.py", title="", remediation=""),
        ],
    )
    text = blank["content"]
    assert "비밀값이 든 파일·값은 저장소에 올릴 수 없습니다" in text
    assert "커밋에서 빼고(.gitignore), 이미 노출됐다면 키를 폐기·재발급하세요" in text
    assert "보안 게이트를 구성하는 파일은 관리자만 바꿀 수 있습니다" in text
    assert "보안 관리자(CODEOWNERS) 승인을 받아 변경하세요" in text
    assert "보안 정책 위반으로 차단되었습니다" in text
    assert "모르면 보안 관리자에게 문의하세요" in text


def test_extra_findings_are_counted_not_printed():
    findings = [_finding(path=f"f{i}.py", title=f"제목{i}") for i in range(4)]
    text = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234", findings=findings,
    )["content"]
    assert "제목0" in text and "제목1" in text and "제목2" in text
    assert "제목3" not in text
    assert "외 1건" in text
    assert "\n4)" not in text


def test_no_findings_uses_reason_categories_only():
    text = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234", findings=[],
        reasons="SECRET:rule.a | TAMPERING:rule.b | SECRET:rule.c",
    )["content"]
    assert "1) [SECRET]" in text
    assert "2) [TAMPERING]" in text
    assert "config/" not in text
    assert "비밀값이 든 파일" in text
    assert "관리자만 바꿀 수 있습니다" in text


def test_content_stays_within_1800_by_dropping_items():
    findings = [
        _finding(path="p" * 200, title="가" * 500, remediation="나" * 500)
        for _ in range(6)
    ]
    text = t.build_targeted(
        actor="dev01", repo="owner/repo", head_sha="abcd1234", findings=findings,
    )["content"]
    assert len(text) <= t.MAX_CONTENT
    assert "외 " in text
    assert text.count("\n   이유:") < 6

    huge = t.build_targeted(
        actor="dev01", repo="o/" + ("a" * 5000), head_sha="abcd1234", findings=[_finding()],
    )["content"]
    assert len(huge) <= t.MAX_CONTENT


def test_when_targeted_is_attached():
    kwargs = {"actor": "dev01", "repo": "owner/repo", "head_sha": "abcd1234", "findings": [_finding()]}
    assert t.targeted_for("ERROR", "single", **kwargs) is None
    assert t.targeted_for("BLOCK", "stale", **kwargs) is None
    assert t.targeted_for("ERROR", "stale", **kwargs) is None
    single = t.targeted_for("BLOCK", "single", **kwargs)
    assert single is not None and "더 막혔습니다" not in single["content"]
    repeat = t.targeted_for("BLOCK", "repeat", repeat_extra=3, **kwargs)
    assert repeat is not None
    assert "(같은 사유로 3번 더 막혔습니다)" in repeat["content"]
    assert "이유: 민감 파일 커밋" in repeat["content"]


def test_try_targeted_drops_message_without_leaking(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)

    def boom(**_kwargs):
        raise RuntimeError("secret-token-value")

    monkeypatch.setattr(t, "build_targeted", boom)
    assert t.try_targeted(actor="dev01", repo="owner/repo", head_sha="abcd1234") is None
    assert "secret-token-value" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_module_does_not_read_evidence_tables():
    with open(t.__file__, encoding="utf-8") as handle:
        source = handle.read()
    assert "finding_evidences" not in source
    assert "credential_finding_details" not in source
def test_markdown_links_and_bidi_are_neutralized():
    """파일 이름으로 가림 링크·굵게·스포일러·방향 바꾸기를 만들 수 없다."""
    doc = t.build_targeted(
        actor="dev_01", repo="o/r", head_sha="abcd1234",
        findings=[_finding(
            path="[여기 클릭](http://evil.example)/x\u202egnp.exe",
            title="**긴급** ||숨김|| ~~x~~",
            remediation="# 제목",
        )],
    )
    text = doc["content"]
    assert re.search(r"(?<!\\)\](\(|$)", text) is None  # 역슬래시 없는 ]( 가 없어야 가림 링크가 안 됨
    assert "\\[여기 클릭\\](http:\u200b//evil.example)" in text
    assert "\\*\\*긴급\\*\\*" in text
    assert "\\|\\|숨김\\|\\|" in text
    assert "\u202e" not in text
    assert "고치는 법: # 제목" in text
    assert "dev\\_01" in text
    assert doc["flags"] == t.SUPPRESS_EMBEDS

# END OF test_track2.py
