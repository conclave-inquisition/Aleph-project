"""Track 2 문구 조립. DB·HTTP 없음. 워커가 이 결과를 Shuffle 본문에 붙인다.

지시서의 findings SQL 은 LIMIT 3 이다. 그러면 4건째부터의 개수를 알 수 없어
"외 N건" 을 만들 수 없다. 그래서 이 모듈의 조회문은 LIMIT 를 빼고,
보여주는 개수(3)와 길이(1800자)는 여기서 자른다.
"""
from __future__ import annotations

import json
import logging
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

log = logging.getLogger("commissar.track2")

MAP_ENV = "COMMISSAR_DISCORD_MAP"
DEFAULT_MAP_PATH = "/etc/commissar/discord-map.json"
MAX_CONTENT = 1800
MAX_ITEMS = 3
PATH_LIMIT = 200
TITLE_LIMIT = 120
FIX_LIMIT = 300
_DISCORD_ID = re.compile(r"[0-9]{17,20}\Z")
# Discord 마크다운으로 해석되는 글자. 앞에 \ 를 붙여 글자 그대로 보이게 한다.
#   [보이는 글](주소) 가림 링크 → [ ] 만 막으면 충분, **굵게** _기울임_ ~~취소선~~ ||스포일러||
#   # 제목·- 목록은 줄 맨 앞에서만 동작하는데 사용자 값은 줄 맨 앞에 오지 않으므로 그대로 둔다.
_MARKDOWN = set("\\*_~|[]")
SUPPRESS_EMBEDS = 4  # Discord 메시지 flags: 링크 미리보기 끄기

DEFAULT_TEXT = {
    "SECRET": (
        "비밀값이 든 파일·값은 저장소에 올릴 수 없습니다",
        "커밋에서 빼고(.gitignore), 이미 노출됐다면 키를 폐기·재발급하세요",
    ),
    "TAMPERING": (
        "보안 게이트를 구성하는 파일은 관리자만 바꿀 수 있습니다",
        "보안 관리자(CODEOWNERS) 승인을 받아 변경하세요",
    ),
}
OTHER_TEXT = (
    "보안 정책 위반으로 차단되었습니다",
    "차단 사유를 확인하고 수정한 뒤 다시 푸시하세요. 모르면 보안 관리자에게 문의하세요",
)

FINDINGS_SQL = """
SELECT category, rule_id, file_path, title, remediation
  FROM findings
 WHERE run_id = $1
 ORDER BY severity, file_path
"""


def escape_text(value: Any, limit: int | None = None) -> str:
    """푸시한 사람이 넣을 수 있는 문자열에서 멘션·줄바꿈을 없앤다."""
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    else:
        raw = getattr(value, "value", None)
        text = raw if isinstance(raw, str) else str(value)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            out.append(" ")
        elif unicodedata.category(ch) == "Cf":
            # 방향 바꾸기(U+202E 등)·폭 없는 문자: 파일 이름을 다르게 보이게 하는 데 쓰인다
            continue
        elif ch in _MARKDOWN:
            out.append("\\" + ch)
        elif ch == "@":
            out.append("@\u200b")
        elif ch == "<":
            out.append("＜")
        elif ch == ">":
            out.append("＞")
        elif ch == "`":
            out.append("'")
        else:
            out.append(ch)
    # 주소 자동 링크 끊기 (http://… 가 눌리는 링크가 되지 않게)
    rendered = "".join(out).replace("://", ":\u200b//")
    if limit is not None and len(rendered) > limit:
        rendered = rendered[:limit]
    return rendered


def valid_discord_id(value: Any) -> str | None:
    if isinstance(value, str) and _DISCORD_ID.fullmatch(value):
        return value
    return None


class DiscordMap:
    """gitea 사용자 이름(소문자) → Discord 사용자 ID. mtime 이 바뀌면 다시 읽는다."""

    def __init__(self, path: str | None = None) -> None:
        if path is None:
            path = os.environ.get(MAP_ENV, DEFAULT_MAP_PATH)
        self.path = path
        self._mtime_ns: int | None = None
        self._state = "init"
        self._names: dict[str, str] = {}

    def get(self, username: str | None) -> str | None:
        self._reload()
        if username is None:
            return None
        key = username.strip().lower() if isinstance(username, str) else ""
        if not key:
            return None
        return self._names.get(key)

    def _reload(self) -> None:
        try:
            mtime_ns = os.stat(self.path).st_mtime_ns
        except OSError:
            if self._state != "missing":
                self._names = {}
                self._mtime_ns = None
                self._state = "missing"
                log.warning("discord-map 을 읽지 못했습니다. 멘션 없이 보냅니다")
            return
        if self._state == "ready" and self._mtime_ns == mtime_ns:
            return
        self._load(mtime_ns)

    def _load(self, mtime_ns: int) -> None:
        try:
            with open(self.path, encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, UnicodeError, json.JSONDecodeError):
            self._fail(mtime_ns, "discord-map 형식이 올바르지 않습니다. 멘션 없이 보냅니다")
            return
        if not isinstance(raw, dict):
            self._fail(mtime_ns, "discord-map 형식이 올바르지 않습니다. 멘션 없이 보냅니다")
            return
        names: dict[str, str] = {}
        skipped = 0
        for key, value in raw.items():
            discord_id = valid_discord_id(value)
            if not isinstance(key, str) or discord_id is None or not key.strip():
                skipped += 1
                continue
            names[key.strip().lower()] = discord_id
        if skipped:
            log.warning("discord-map 항목을 건너뛰었습니다")
        self._names = names
        self._mtime_ns = mtime_ns
        self._state = "ready"

    def _fail(self, mtime_ns: int, message: str) -> None:
        self._names = {}
        self._mtime_ns = mtime_ns
        self._state = "ready"
        log.warning(message)


def categories_from_reasons(reasons: Any) -> list[str]:
    found: list[str] = []
    seen = set()
    for part in str(reasons or "").split("|"):
        if ":" not in part:
            continue
        category = part.split(":", 1)[0].strip().upper()
        if category and category not in seen:
            seen.add(category)
            found.append(category)
    return found


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    raw = getattr(value, "value", None)
    if isinstance(raw, str):
        return raw.strip()
    return str(value).strip()


def _category(value: Any) -> str:
    text = _text(value).upper()
    return text or "OTHER"


def _pair(category: str, title: Any, remediation: Any) -> tuple:
    default_reason, default_fix = DEFAULT_TEXT.get(category, OTHER_TEXT)
    reason = _text(title) or default_reason
    fix = _text(remediation) or default_fix
    return reason, fix


def normalize_findings(findings: Sequence[Mapping[str, Any]] | None, reasons: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if findings:
        for row in findings:
            category = _category(row.get("category"))
            reason, fix = _pair(category, row.get("title"), row.get("remediation"))
            path = _text(row.get("file_path"))
            items.append({
                "category": category,
                "path": path or None,
                "reason": reason,
                "fix": fix,
            })
        return items
    categories = categories_from_reasons(reasons) or ["OTHER"]
    for category in categories:
        reason, fix = _pair(category, None, None)
        items.append({"category": category, "path": None, "reason": reason, "fix": fix})
    return items


def _item_block(index: int, item: Mapping[str, Any]) -> str:
    category = escape_text(item.get("category"), 40)
    path = item.get("path")
    if path:
        head = f"{index}) [{category}] {escape_text(path, PATH_LIMIT)}"
    else:
        head = f"{index}) [{category}]"
    reason = escape_text(item.get("reason"), TITLE_LIMIT)
    fix = escape_text(item.get("fix"), FIX_LIMIT)
    return f"{head}\n   이유: {reason}\n   고치는 법: {fix}"


def _header(actor: Any, discord_id: str | None, repo: Any, head_sha: Any) -> str:
    repo_text = escape_text(repo)
    sha = escape_text(head_sha).replace(" ", "")[:8] or "-"
    if discord_id:
        return f"<@{discord_id}> 푸시가 차단됐습니다 · 레포 {repo_text} · 커밋 {sha}"
    who = escape_text(actor) or "알 수 없는 사용자"
    return f"{who} 님(Discord 미등록) 푸시가 차단됐습니다 · 레포 {repo_text} · 커밋 {sha}"


def render_content(
    actor: Any,
    discord_id: str | None,
    repo: Any,
    head_sha: Any,
    items: Sequence[Mapping[str, Any]],
    repeat_extra: int | None,
) -> str:
    header = _header(actor, discord_id, repo, head_sha)
    tail = ""
    if repeat_extra is not None and repeat_extra > 0:
        tail = f"(같은 사유로 {int(repeat_extra)}번 더 막혔습니다)"
    total = len(items)
    show = min(MAX_ITEMS, total)
    while True:
        lines = [header]
        lines.extend(_item_block(i + 1, items[i]) for i in range(show))
        hidden = total - show
        if hidden > 0:
            lines.append(f"외 {hidden}건")
        if tail:
            lines.append(tail)
        text = "\n".join(lines)
        if len(text) <= MAX_CONTENT or show == 0:
            if len(text) > MAX_CONTENT:
                return text[:MAX_CONTENT]
            return text
        show -= 1


def should_target(decision: str | None, kind: str = "single") -> bool:
    """single=개별, repeat=반복 요약, stale=밀린 요약."""
    if kind == "stale":
        return False
    if kind == "repeat":
        return True
    return str(decision or "").upper() == "BLOCK"


def build_targeted(
    *,
    actor: Any,
    repo: Any,
    head_sha: Any,
    findings: Sequence[Mapping[str, Any]] | None = None,
    reasons: Any = "",
    discord_id: str | None = None,
    repeat_extra: int | None = None,
) -> dict[str, Any]:
    safe_id = valid_discord_id(discord_id)
    items = normalize_findings(findings, reasons)
    content = render_content(actor, safe_id, repo, head_sha, items, repeat_extra)
    return {
        "content": content,
        "allowed_mentions": {"parse": [], "users": [safe_id] if safe_id else []},
        "flags": SUPPRESS_EMBEDS,
        "actor": escape_text(actor),
        "mapped": safe_id is not None,
    }


def targeted_for(decision: str | None, kind: str = "single", **kwargs: Any) -> dict[str, Any] | None:
    if not should_target(decision, kind):
        return None
    return build_targeted(**kwargs)


def try_targeted(**kwargs: Any) -> dict[str, Any] | None:
    """문구 조립이 실패해도 호출자가 Track 1 은 보낼 수 있게 None 만 돌려준다."""
    try:
        return build_targeted(**kwargs)
    except Exception as exc:  # noqa: BLE001  파일 내용이 로그로 나가지 않게 종류만
        log.warning("targeted 를 만들지 못했습니다 (%s)", type(exc).__name__)
        return None
# END OF track2.py
