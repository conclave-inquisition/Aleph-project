"""스캐너 엔진 (PART 1). 지금은 stage2(Semgrep, Ruff)만 있다.

푸시된 코드는 읽기만 한다. 실행·import·빌드하지 않는다.
도구 출력에는 코드가 섞여 있다. 응답에는 위치, 규칙 이름, 우리가 쓴 문구만 옮긴다.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import tempfile
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from contracts.models_v1_2_3 import FindingCategory, Severity
from core.scanner.engine import ScanJob, ToolError, ToolResult, run_tool
from core.scanner.protocol import (
    MAX_FINDINGS,
    REQUIRED_TOOLS,
    NotAnalyzed,
    ScannerFinding,
    ScanResponse,
    Stage,
    ToolRun,
)

log = logging.getLogger("commissar.scanner")

RULES_DIR = Path(__file__).resolve().parent / "rules" / "semgrep"
MAX_OUTPUT = 16 * 1024 * 1024
SELF_CHECK_SECONDS = 60.0
MAX_ADVICE = 50
MAX_PATH_BYTES = 400
HEAD_BYTES = 8192

_RULE_ID = re.compile(r"""^\s*(?:-\s+)?id:\s*["']?([A-Za-z0-9._-]+)["']?\s*(?:#.*)?$""", re.MULTILINE)
_PLAIN_SUFFIX = re.compile(r"\.[a-z0-9]{1,10}")

_PYTHON_SUFFIXES = (".py", ".pyi")
# 확장자만 보고 "코드 아님"으로 둔다. .svg 와 .html 은 스크립트가 들어갈 수 있어 넣지 않는다.
_NOT_CODE_SUFFIXES = {
    ".md", ".rst", ".txt", ".csv", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".lock",
}
_NOT_CODE_NAMES = {"license", ".gitignore", ".gitattributes", ".editorconfig", ".dockerignore"}

# PEP 263. Python 은 이 선언대로 파일을 풀어 읽지만 검사 도구는 UTF-8 로만 읽는다.
# utf-7, unicode_escape 같은 인코딩을 쓰면 주석처럼 보이는 줄에 코드를 숨길 수 있다.
_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_SAFE_CODINGS = {
    "utf-8", "utf8", "utf-8-sig", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1", "iso-8859-15",
    "euc-kr", "cp949",
}

# Ruff 의 message 에는 변수 이름이 들어 있어 쓰지 않는다
_ADVICE = {
    "F401": ("쓰지 않는 import", "쓰지 않는 import 를 지우세요."),
    "F811": ("같은 이름을 다시 정의함", "앞의 정의가 쓰이지 않습니다. 이름을 바꾸거나 하나를 지우세요."),
    "F841": ("쓰지 않는 변수", "값을 쓰지 않는다면 변수를 지우세요."),
    "PERF102": ("딕셔너리 순회 개선", "키나 값 하나만 쓴다면 keys() 나 values() 를 쓰세요."),
    "PERF401": ("리스트 만들기 개선", "반복해서 append 하는 대신 리스트 컴프리헨션을 쓰세요."),
    "C416": ("필요 없는 컴프리헨션", "list() 나 set() 으로 바꾸세요."),
}
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
}


class EngineStartError(RuntimeError):
    """시작 자체 점검 실패. 문장에는 규칙 이름까지만 넣는다."""


class WorkspaceReadError(RuntimeError):
    """작업 폴더를 끝까지 읽지 못했다. 경로를 넣지 않는다."""


class _ToolFailed(Exception):
    def __init__(self, code: str, status: str = "FAILED", exit_code: int | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.exit_code = exit_code


@dataclass
class _Outcome:
    """도구 하나의 결과. 실패했으면 run 만 의미가 있다."""

    run: ToolRun
    findings: list[ScannerFinding] = field(default_factory=list)
    broken: set[str] = field(default_factory=set)  # 도구가 제대로 읽지 못한 파일
    scanned: set[str] = field(default_factory=set)

    @property
    def ok(self) -> bool:
        return self.run.status == "COMPLETED"


def _semgrep_argv(rules: Path, target: Path) -> list[str]:
    """기본 설정은 tests/ 와 큰 파일을 건너뛰고, 푸시된 파일과 주석으로 검사를 끌 수 있다."""
    return [
        "semgrep", "scan", "--config", os.fspath(rules), "--json",
        "--metrics=off", "--disable-version-check",
        "--x-ignore-semgrepignore-files", "--disable-nosem", "--no-git-ignore",
        "--max-target-bytes", "0",
        "--timeout", "5", "--timeout-threshold", "3", "--jobs", "1",
        os.fspath(target),
    ]


def _ruff_argv(paths: Sequence[str]) -> list[str]:
    """폴더를 주면 .venv, node_modules 등을 건너뛴다. 파일을 직접 준다."""
    return [
        "ruff", "check", "--isolated", "--no-cache", "--no-respect-gitignore", "--ignore-noqa",
        "--output-format", "json", "--exit-zero", "--select", ",".join(["E9", *_ADVICE]),
        "--", *paths,
    ]


def _execute(argv: Sequence[str], deadline: float) -> ToolResult:
    """정상 종료한 결과만 돌려준다. 작업 폴더가 아닌 곳에서 실행한다."""
    try:
        result = run_tool(argv, deadline, Path(tempfile.gettempdir()), MAX_OUTPUT)
    except ToolError:
        raise _ToolFailed("P1_TOOL_LAUNCH_ERROR") from None
    if result.timed_out:
        raise _ToolFailed("P1_TOOL_TIMEOUT", status="TIMEOUT")
    if result.overflow:
        raise _ToolFailed("P1_TOOL_OUTPUT_LIMIT")
    if result.exit_code != 0:
        raise _ToolFailed("P1_TOOL_EXIT_ERROR", exit_code=result.exit_code)
    return result


def _bad_output() -> _ToolFailed:
    return _ToolFailed("P1_TOOL_BAD_OUTPUT", exit_code=0)


def _load(raw: bytes, kind: type) -> Any:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise _bad_output() from None
    return _want(data, kind)


def _want(value: Any, kind: type) -> Any:
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise _bad_output()
    return value


def _relative(value: Any, root: Path) -> str:
    """도구가 준 절대 경로를 작업 폴더 기준으로 바꾼다. 폴더 밖이면 결과를 믿지 않는다."""
    try:
        return Path(_want(value, str)).relative_to(root).as_posix()
    except ValueError:
        raise _bad_output() from None


def _rule_ids(rules: Path) -> list[str]:
    """YAML 패키지 없이 규칙 이름만 읽는다. metadata 안에 id 를 쓰면 규칙으로 세어 시작하지 못한다."""
    found: list[str] = []
    try:
        files = sorted(p for p in rules.rglob("*") if p.suffix in (".yaml", ".yml") and p.is_file())
        for path in files:
            found += _RULE_ID.findall(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise EngineStartError("규칙 파일을 읽지 못했습니다") from None
    if not found:
        raise EngineStartError("규칙이 없습니다")
    for name in found:
        if found.count(name) > 1:
            raise EngineStartError(f"규칙 이름이 겹칩니다: {name}")
    return found


def _known_rule(check_id: Any, known: Iterable[str]) -> str:
    """check_id 앞에는 규칙 폴더 경로가 붙는다. 아는 규칙 이름으로 되돌린다."""
    text = _want(check_id, str)
    matches = [name for name in known if text == name or text.endswith("." + name)]
    if not matches:
        raise _bad_output()
    return max(matches, key=len)


def _semgrep_finding(item: Any, root: Path, known: Iterable[str]) -> ScannerFinding:
    _want(item, dict)
    meta = _want(_want(_want(item.get("extra"), dict).get("metadata"), dict).get("commissar"), dict)
    try:
        # extra.lines 는 코드 원문이고, extra.message 에는 $X 자리에 코드가 들어갈 수 있다. 둘 다 쓰지 않는다.
        return ScannerFinding(
            tool="semgrep",
            rule_id=_known_rule(item.get("check_id"), known),
            category=meta.get("category"),
            severity=meta.get("severity"),
            title=meta.get("title"),
            description=meta.get("description"),
            remediation=meta.get("remediation"),
            path=_relative(item.get("path"), root),
            start_line=_want(_want(item.get("start"), dict).get("line"), int),
            end_line=_want(_want(item.get("end"), dict).get("line"), int),
        )
    except ValueError:  # pydantic 의 ValidationError 포함
        raise _bad_output() from None


def _parse_semgrep(raw: bytes, root: Path, known: Iterable[str]) -> tuple[list[ScannerFinding], set[str], set[str], str]:
    """(탐지, 못 읽은 파일, 읽은 파일, 버전)"""
    data = _load(raw, dict)
    broken: set[str] = set()
    for item in _want(data.get("errors"), list):
        _want(item, dict)
        # 파일 하나의 문제(문법, 시간 초과)는 level 이 warn 이고 path 가 있다. 나머지는 도구 자체의 문제다.
        if item.get("level") == "error" or not item.get("path"):
            raise _ToolFailed("P1_TOOL_REPORTED_ERROR", exit_code=0)
        broken.add(_relative(item["path"], root))
    if data.get("skipped_rules"):
        raise _ToolFailed("P1_TOOL_REPORTED_ERROR", exit_code=0)
    scanned = {_relative(p, root) for p in _want(_want(data.get("paths"), dict).get("scanned"), list)}
    findings = [_semgrep_finding(item, root, known) for item in _want(data.get("results"), list)]
    return findings, broken, scanned, _want(data.get("version"), str)[:32]


def _ruff_finding(rule: str, path: str, line: int | None) -> ScannerFinding:
    if rule == "syntax":
        return ScannerFinding(
            tool="ruff", rule_id="commissar.syntax.python",
            category=FindingCategory.CONFIG, severity=Severity.MEDIUM,
            title="Python 문법 오류", description="문법이 깨져 있어 이 파일을 제대로 검사하지 못했습니다.",
            remediation="문법 오류를 고친 뒤 다시 푸시하세요.", path=path, start_line=line, end_line=line,
        )
    if rule == "unreadable":
        return ScannerFinding(
            tool="ruff", rule_id="commissar.unreadable.python",
            category=FindingCategory.CONFIG, severity=Severity.MEDIUM,
            title="읽을 수 없는 Python 파일",
            description="UTF-8 이 아니거나 허용하지 않는 인코딩 선언이 있어 이 파일을 검사하지 못했습니다.",
            remediation="UTF-8 로 저장하고 인코딩 선언을 지운 뒤 다시 푸시하세요.", path=path,
        )
    title, remediation = _ADVICE[rule]
    return ScannerFinding(
        tool="ruff", rule_id="ruff." + rule, category=FindingCategory.SAST, severity=Severity.INFO,
        title=title, description="개선 권고입니다. 푸시를 막지 않습니다.", remediation=remediation,
        path=path, start_line=line, end_line=line,
    )


def _parse_ruff(raw: bytes, root: Path) -> tuple[list[ScannerFinding], set[str]]:
    """(탐지, 못 읽은 파일). 문법 오류는 파일마다 첫 줄 하나만 남긴다."""
    syntax: dict[str, int] = {}
    unreadable: set[str] = set()
    advice: set[tuple[str, int, str]] = set()
    for item in _load(raw, list):
        _want(item, dict)
        path = _relative(item.get("filename"), root)
        code = item.get("code")
        if code == "E902":
            unreadable.add(path)
            continue
        line = max(1, _want(_want(item.get("location"), dict).get("row"), int))
        if code is None or code == "invalid-syntax" or str(code).startswith("E9"):
            syntax[path] = min(line, syntax.get(path, line))
        elif code in _ADVICE:
            advice.add((path, line, code))
        else:
            raise _bad_output()
    findings = [_ruff_finding("unreadable", path, None) for path in unreadable]
    findings += [_ruff_finding("syntax", path, line) for path, line in syntax.items() if path not in unreadable]
    findings += [_ruff_finding(code, path, line) for path, line, code in sorted(advice)[:MAX_ADVICE]]
    return findings, unreadable | set(syntax)


def _list_files(root: Path) -> list[str]:
    """일반 파일 전부. 링크는 따라가지 않는다. 못 읽는 폴더가 있으면 조용히 넘기지 않고 멈춘다."""
    def stop(_error: OSError) -> None:
        raise WorkspaceReadError("작업 폴더를 읽지 못했습니다") from None

    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=stop, followlinks=False):
        dirnames[:] = [name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))]
        for name in filenames:
            full = Path(dirpath) / name
            try:
                if not stat.S_ISREG(os.lstat(full).st_mode):
                    continue
                rel = full.relative_to(root).as_posix()
                too_long = len(rel.encode("utf-8")) > MAX_PATH_BYTES
            except (OSError, ValueError):  # UTF-8 이 아닌 이름은 ValueError 다
                raise WorkspaceReadError("작업 폴더를 읽지 못했습니다") from None
            if too_long:
                raise WorkspaceReadError("작업 폴더를 읽지 못했습니다")
            files.append(rel)
    return sorted(files)


def _heads(root: Path, files: Iterable[str]) -> dict[str, bytes]:
    heads: dict[str, bytes] = {}
    for rel in files:
        try:
            with open(root / rel, "rb") as handle:
                heads[rel] = handle.read(HEAD_BYTES)
        except OSError:
            raise WorkspaceReadError("작업 폴더를 읽지 못했습니다") from None
    return heads


def _is_python(rel: str) -> bool:
    return rel.lower().endswith(_PYTHON_SUFFIXES)


def _hides_code(head: bytes) -> bool:
    """Python 이 UTF-8 과 다르게 읽는 인코딩을 선언했는지. 선언은 앞의 두 줄에서만 효과가 있다."""
    for line in re.split(rb"\r\n|\r|\n", head.removeprefix(b"\xef\xbb\xbf"))[:2]:
        match = _CODING.match(line)
        if match:
            return match.group(1).decode("ascii", "replace").lower().replace("_", "-") not in _SAFE_CODINGS
    return False


def _suffix_group(rel: str) -> str:
    """확장자는 푸시한 사람이 정하는 글자라 평범한 것만 그대로 쓴다."""
    suffix = Path(rel).suffix.lower()
    if not suffix:
        return "확장자 없음"
    return suffix if _PLAIN_SUFFIX.fullmatch(suffix) else "그 밖의 확장자"


def _reason(rel: str, head: bytes, ruff: _Outcome, semgrep: _Outcome) -> str | None:
    """검사했으면 None, 아니면 이유. 지시서 4.3절 표의 순서를 지킨다."""
    if rel in ruff.broken or rel in semgrep.broken:
        return "PARSE_ERROR"
    if rel in semgrep.scanned:
        # Semgrep 은 UTF-16 파일도 읽었다고 하지만 아무것도 찾지 못한다
        unchecked_python = _is_python(rel) and not ruff.ok
        return "PARSE_ERROR" if b"\0" in head or unchecked_python else None
    if not head.startswith(b"#!"):
        path = Path(rel.lower())
        if path.suffix in _NOT_CODE_SUFFIXES or path.name in _NOT_CODE_NAMES:
            return "NOT_CODE"
        if b"\0" in head:
            return "BINARY"
    return "UNSUPPORTED_LANGUAGE" if semgrep.ok else "PARSE_ERROR"


def _coverage_findings(skipped: Sequence[NotAnalyzed], reported: set[str]) -> list[ScannerFinding]:
    """검사했어야 하는데 못 한 파일을 REVIEW 거리로 남긴다. reported 는 Ruff 가 이미 알린 파일."""
    findings = [
        ScannerFinding(
            tool="semgrep", rule_id="commissar.not-analyzed.parse-error",
            category=FindingCategory.CONFIG, severity=Severity.MEDIUM,
            title="끝까지 검사하지 못한 파일",
            description="문법이 깨졌거나 검사가 너무 오래 걸려 이 파일을 끝까지 보지 못했습니다.",
            remediation="문법과 인코딩을 확인하고, 파일이 크면 나누어 다시 푸시하세요.", path=item.path,
        )
        for item in skipped if item.reason == "PARSE_ERROR" and item.path not in reported
    ]
    groups: dict[str, list[str]] = {}
    for item in skipped:
        if item.reason == "UNSUPPORTED_LANGUAGE":
            groups.setdefault(_suffix_group(item.path), []).append(item.path)
    for suffix, paths in groups.items():
        findings.append(ScannerFinding(
            tool="semgrep", rule_id="commissar.not-analyzed.unsupported",
            category=FindingCategory.CONFIG, severity=Severity.MEDIUM,
            title="검사 규칙이 없는 파일",
            description=f"아직 검사 규칙이 없는 종류입니다({suffix}, {len(paths)}개). 사람이 확인해야 합니다.",
            remediation="리뷰어에게 이 파일의 내용을 설명하세요.", path=min(paths),
        ))
    return findings


def _limit(findings: Iterable[ScannerFinding]) -> tuple[list[ScannerFinding], bool]:
    """순서를 고정하고, 상한을 넘으면 심각도가 낮은 것부터 버린다."""
    unique = {(f.tool, f.rule_id, f.path, f.start_line): f for f in findings}
    ordered = sorted(
        unique.values(),
        key=lambda f: (_SEVERITY_ORDER[f.severity], f.path, f.start_line or 0, f.rule_id, f.tool),
    )
    return ordered[:MAX_FINDINGS], len(ordered) > MAX_FINDINGS


class Engine:
    """COMMISSAR_SCAN_ENGINE=modules.p1.engine:Engine"""

    def __init__(self, rules: Path | None = None) -> None:
        self._rules = Path(os.path.abspath(rules or RULES_DIR))
        try:
            self._known = _rule_ids(self._rules)
            self._versions = self._self_check()
        except EngineStartError as exc:
            # 엔진을 불러오는 쪽이 예외 문장을 지우므로 이유를 여기서 남긴다
            log.error("엔진 자체 점검 실패: %s", exc)
            raise
        log.info("엔진 자체 점검 통과: 규칙 %d개", len(self._known))

    def _self_check(self) -> dict[str, str]:
        """Semgrep 은 패턴이 깨진 규칙이 있어도 오류 없이 0건을 준다.

        모든 규칙이 자기 견본에서 실제로 걸리는지 보고, 아니면 시작하지 않는다.
        """
        deadline = time.monotonic() + SELF_CHECK_SECONDS
        try:
            ruff = _execute(["ruff", "--version"], deadline).stdout.decode("utf-8", "replace").split()
            raw = _execute(_semgrep_argv(self._rules, self._rules), deadline).stdout
            findings, broken, _scanned, version = _parse_semgrep(raw, self._rules, self._known)
        except _ToolFailed as exc:
            raise EngineStartError(f"도구를 실행하지 못했습니다 ({exc.code})") from None
        if broken:
            raise EngineStartError("규칙 견본을 끝까지 읽지 못했습니다")
        silent = sorted(set(self._known) - {item.rule_id for item in findings})
        if silent:
            raise EngineStartError("견본에서 걸리지 않는 규칙: " + ", ".join(silent))
        return {"semgrep": version, "ruff": (ruff[-1] if ruff else "unknown")[:32]}

    def run(self, job: ScanJob) -> ScanResponse:
        root = Path(os.path.abspath(job.workspace))
        files = _list_files(root)
        if job.stage is not Stage.STAGE2:
            return self._not_implemented(job, files)
        heads = _heads(root, files)
        ruff = self._run_ruff(job, root, heads)
        semgrep = self._run_semgrep(job, root)

        analyzed: list[str] = []
        skipped: list[NotAnalyzed] = []
        for rel in files:
            reason = _reason(rel, heads[rel], ruff, semgrep)
            if reason is None:
                analyzed.append(rel)
            else:
                skipped.append(NotAnalyzed(path=rel, reason=reason))  # type: ignore[arg-type]

        found = ruff.findings + semgrep.findings
        if semgrep.ok:
            # Ruff 가 실패했으면 그 실패로 이미 막힌다. Python 파일마다 알릴 필요가 없다.
            silent = ruff.broken if ruff.ok else ruff.broken | {f for f in files if _is_python(f)}
            found = found + _coverage_findings(skipped, silent)
        findings, truncated = _limit(found)
        tools = [
            outcome.run.model_copy(update={"findings_count": sum(f.tool == outcome.run.name for f in findings)})
            for outcome in (semgrep, ruff)
        ]
        return ScanResponse(
            run_id=job.run_id, stage=job.stage, tools=tools, findings=findings, truncated=truncated,
            analyzed=analyzed, not_analyzed=skipped,
        )

    def _tool_run(self, name: str, started: float, failed: _ToolFailed | None = None) -> ToolRun:
        if failed is not None:
            log.warning("도구 실패 %s %s", name, failed.code)
        return ToolRun(
            name=name, version=self._versions[name],
            status=failed.status if failed else "COMPLETED",  # type: ignore[arg-type]
            exit_code=failed.exit_code if failed else 0,
            error_code=failed.code if failed else None,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    def _run_ruff(self, job: ScanJob, root: Path, heads: dict[str, bytes]) -> _Outcome:
        started = time.monotonic()
        targets = [os.fspath(root / rel) for rel in heads if _is_python(rel)]
        findings: list[ScannerFinding] = []
        broken: set[str] = set()
        try:
            if targets:
                findings, broken = _parse_ruff(_execute(_ruff_argv(targets), job.deadline).stdout, root)
        except _ToolFailed as exc:
            return _Outcome(self._tool_run("ruff", started, exc))
        hiding = {rel for rel, head in heads.items() if _is_python(rel) and _hides_code(head)} - broken
        findings += [_ruff_finding("unreadable", rel, None) for rel in hiding]
        return _Outcome(self._tool_run("ruff", started), findings, broken | hiding)

    def _run_semgrep(self, job: ScanJob, root: Path) -> _Outcome:
        started = time.monotonic()
        try:
            raw = _execute(_semgrep_argv(self._rules, root), job.deadline).stdout
            findings, broken, scanned, _version = _parse_semgrep(raw, root, self._known)
        except _ToolFailed as exc:
            return _Outcome(self._tool_run("semgrep", started, exc))
        return _Outcome(self._tool_run("semgrep", started), findings, broken, scanned)

    def _not_implemented(self, job: ScanJob, files: Sequence[str]) -> ScanResponse:
        """비밀값과 파일 종류 검사는 아직 없다. 했다고 하지 않고 실패로 알려 푸시가 막히게 둔다."""
        return ScanResponse(
            run_id=job.run_id, stage=job.stage,
            tools=[
                ToolRun(name=name, status="FAILED", error_code="P1_NOT_IMPLEMENTED", duration_ms=0)
                for name in REQUIRED_TOOLS[job.stage]
            ],
            not_analyzed=[NotAnalyzed(path=rel, reason="PARSE_ERROR") for rel in files],
        )

# END OF engine.py
