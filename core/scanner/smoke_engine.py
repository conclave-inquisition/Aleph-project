"""시험용 엔진. 도구를 실행하지 않고 파일 안의 표시만 본다.

표시는 바이트로만 찾고, 파일 내용·절대 경로는 로그와 예외에 넣지 않는다.
"""
from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

from core.scanner.engine import ScanJob
from core.scanner.protocol import (
    NotAnalyzed,
    ScannerFinding,
    ScanResponse,
    Stage,
    ToolRun,
)

log = logging.getLogger("commissar.scanner")

_MARKERS = (
    ("block", b"COMMISSAR-SMOKE-BLOCK"),
    ("review", b"COMMISSAR-SMOKE-REVIEW"),
    ("timeout", b"COMMISSAR-SMOKE-TIMEOUT"),
)
_WINDOW = max(len(token) for _, token in _MARKERS) - 1


class SmokeError(RuntimeError):
    """시험용 엔진이 결과를 만들지 못했다. 경로와 내용은 넣지 않는다."""


def _saw_markers(path: Path) -> set[str]:
    found: set[str] = set()
    pending = dict(_MARKERS)
    tail = b""
    with open(path, "rb") as handle:
        while pending:
            chunk = handle.read(65536)
            if not chunk:
                break
            data = tail + chunk
            for name, token in list(pending.items()):
                if token in data:
                    found.add(name)
                    del pending[name]
            tail = data[-_WINDOW:] if _WINDOW else b""
    return found


def _stop(_error: OSError) -> None:
    """폴더를 못 읽으면 멈춘다. 조용히 넘기면 그 안의 파일이 검사에서 빠진다."""
    raise SmokeError("결과를 만들지 못했습니다") from None


def _list_files(workspace: Path) -> tuple[list[str], list[NotAnalyzed], set[str], dict[str, str]]:
    """일반 파일만. 심볼릭 링크는 따라가지 않고 목록에도 넣지 않는다."""
    analyzed: list[str] = []
    not_analyzed: list[NotAnalyzed] = []
    present: set[str] = set()
    first: dict[str, str] = {}
    root = Path(workspace)
    for dirpath, dirnames, filenames in os.walk(root, onerror=_stop, followlinks=False):
        kept: list[str] = []
        for name in dirnames:
            full = Path(dirpath) / name
            try:
                if not stat.S_ISLNK(os.lstat(full).st_mode):
                    kept.append(name)
            except OSError as exc:
                _stop(exc)
        dirnames[:] = kept
        for name in filenames:
            full = Path(dirpath) / name
            try:
                mode = os.lstat(full).st_mode
            except OSError as exc:
                _stop(exc)
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                continue
            try:
                rel = full.relative_to(root).as_posix()
                too_long = len(rel.encode("utf-8")) > 400
            except ValueError:  # UTF-8 이 아닌 파일 이름도 여기로 온다
                raise SmokeError("결과를 만들지 못했습니다") from None
            if too_long:
                raise SmokeError("결과를 만들지 못했습니다")
            try:
                seen = _saw_markers(full)
            except OSError:
                not_analyzed.append(NotAnalyzed(path=rel, reason="PARSE_ERROR"))
                continue
            analyzed.append(rel)
            for marker in seen:
                present.add(marker)
                first.setdefault(marker, rel)
    analyzed.sort()
    not_analyzed.sort(key=lambda item: item.path)
    return analyzed, not_analyzed, present, first


def _completed(name: str, count: int) -> ToolRun:
    return ToolRun(
        name=name, version="smoke", status="COMPLETED", exit_code=0,
        error_code=None, duration_ms=0, findings_count=count,
    )


def _timeout(name: str) -> ToolRun:
    return ToolRun(
        name=name, version="smoke", status="TIMEOUT", exit_code=None,
        error_code="P1_TOOL_TIMEOUT", duration_ms=0, findings_count=0,
    )


def _finding(tool: str, rule_id: str, category: str, severity: str, path: str, title: str) -> ScannerFinding:
    return ScannerFinding(
        tool=tool,
        rule_id=rule_id,
        category=category,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        title=title,
        description="시험용 표시가 있습니다. 파일 내용은 포함하지 않습니다.",
        remediation="시험용 표시를 지우고 다시 푸시하세요.",
        path=path,
    )


class SmokeEngine:
    """연결 확인용. 실제 검사는 하지 않는다."""

    def __init__(self) -> None:
        log.warning("시험용 엔진: 실제 검사를 하지 않음")

    def run(self, job: ScanJob) -> ScanResponse:
        analyzed, not_analyzed, present, first = _list_files(job.workspace)
        findings: list[ScannerFinding] = []
        if job.stage is Stage.STAGE1:
            count = 0
            if "block" in present:
                findings.append(_finding(
                    "gitleaks", "commissar.smoke.secret", "SECRET", "CRITICAL",
                    first["block"], "시험용 비밀값 표시",
                ))
                count = 1
            tools = [_completed("gitleaks", count), _completed("filetype", 0)]
        else:
            # stage2: 시간 초과 표시가 있으면 리뷰 표시보다 우선한다. 실제로 기다리지 않는다.
            if "timeout" in present:
                tools = [_timeout("semgrep"), _completed("ruff", 0)]
            else:
                count = 0
                if "review" in present:
                    findings.append(_finding(
                        "semgrep", "commissar.smoke.review", "SAST", "MEDIUM",
                        first["review"], "시험용 점검 표시",
                    ))
                    count = 1
                tools = [_completed("semgrep", count), _completed("ruff", 0)]
        return ScanResponse(
            run_id=job.run_id,
            stage=job.stage,
            tools=tools,
            findings=findings,
            truncated=False,
            analyzed=analyzed,
            not_analyzed=not_analyzed,
        )

# END OF smoke_engine.py
