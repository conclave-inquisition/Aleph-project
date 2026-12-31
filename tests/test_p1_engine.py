"""P1 스캐너 엔진 stage2.

"가"는 도구 출력을 가짜로 넣어 어디서나 돈다. "나"는 semgrep 과 ruff 가 설치된 곳에서만 돈다.
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from uuid import uuid4

import pytest

from core.scanner.engine import ScanJob, ToolError, ToolResult
from core.scanner.protocol import MAX_FINDINGS, ScanResponse, Stage
from modules.p1 import engine as p1

RULE = "commissar.sabotage.date-trigger"
LEAK = "LEAK-CODE-MARK"
META = {"category": "SAST", "severity": "MEDIUM", "title": "제목", "description": "설명", "remediation": "고치는 법"}


# ---- 가짜 도구 ----

def _ok(data) -> ToolResult:
    return ToolResult(exit_code=0, stdout=json.dumps(data).encode(), stderr=b"", timed_out=False, overflow=False)


def _hit(path, rule="rules.semgrep." + RULE, line=4, meta=META):
    return {
        "check_id": rule, "path": str(path), "start": {"line": line, "col": 1}, "end": {"line": line + 1, "col": 1},
        "extra": {"message": LEAK, "lines": LEAK, "metadata": {"commissar": meta}},
    }


def _semgrep(root, scanned=(), results=(), errors=(), **extra):
    return _ok({
        "version": "1.190.0", "results": list(results), "errors": list(errors),
        "paths": {"scanned": [str(root / name) for name in scanned]}, "skipped_rules": [], **extra,
    })


def _ruff_item(path, code, row=1):
    return {"code": code, "filename": str(path), "message": LEAK, "location": {"row": row, "column": 1}}


class FakeTools:
    """run_tool 자리에 들어간다. 자체 점검(규칙 폴더 검사)은 늘 통과시킨다."""

    def __init__(self) -> None:
        self.semgrep: ToolResult | Exception | None = None
        self.ruff: ToolResult | Exception = _ok([])
        self.self_check: ToolResult | None = None
        self.calls: list[list[str]] = []
        self.cwds: list[Path] = []

    def __call__(self, argv, deadline, cwd, max_output):
        self.calls.append(list(argv))
        self.cwds.append(cwd)
        if argv[:2] == ["ruff", "--version"]:
            return ToolResult(0, b"ruff 0.17.8\n", b"", False, False)
        if argv[0] == "ruff":
            answer = self.ruff
        elif argv[-1] == argv[argv.index("--config") + 1]:
            rules = Path(argv[-1])
            answer = self.self_check or _semgrep(rules, results=[_hit(rules / "sample.py")])
        else:
            answer = self.semgrep
        if isinstance(answer, Exception):
            raise answer
        assert answer is not None
        return answer


@pytest.fixture
def tools(monkeypatch):
    fake = FakeTools()
    monkeypatch.setattr(p1, "run_tool", fake)
    return fake


def _write(root: Path, files: dict[str, bytes | str]) -> Path:
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
    return root


def _run(root: Path, stage: Stage = Stage.STAGE2, engine: p1.Engine | None = None) -> ScanResponse:
    job = ScanJob(run_id=uuid4(), stage=stage, workspace=root, deadline=time.monotonic() + 60)
    response = (engine or p1.Engine()).run(job)
    # 서비스가 내보낼 때와 같은 검증
    checked = ScanResponse.model_validate_json(response.model_dump_json())
    present = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    covered = checked.analyzed + [item.path for item in checked.not_analyzed]
    assert sorted(covered) == sorted(present)
    for tool in checked.tools:
        assert tool.findings_count == sum(item.tool == tool.name for item in checked.findings)
    return checked


def _reasons(response: ScanResponse) -> dict[str, str]:
    return {item.path: item.reason for item in response.not_analyzed}


def _tool(response: ScanResponse, name: str):
    return next(item for item in response.tools if item.name == name)


# ---- 가. 도구 없이 ----

def test_semgrep_finding_is_converted_without_code(tmp_path, tools):
    root = _write(tmp_path / "ws", {"tests/한글 이름.py": "x = 1\n"})
    tools.semgrep = _semgrep(root, ["tests/한글 이름.py"], [_hit(root / "tests" / "한글 이름.py")])
    tools.ruff = _ok([_ruff_item(root / "tests" / "한글 이름.py", "F401", 3)])
    response = _run(root)
    found, advice = response.findings
    assert (found.tool, found.rule_id, found.category.value, found.severity.value) == ("semgrep", RULE, "SAST", "MEDIUM")
    assert (found.path, found.start_line, found.end_line) == ("tests/한글 이름.py", 4, 5)
    assert (found.title, found.description, found.remediation) == ("제목", "설명", "고치는 법")
    assert (advice.rule_id, advice.category.value, advice.severity.value) == ("ruff.F401", "SAST", "INFO")
    assert response.analyzed == ["tests/한글 이름.py"]
    assert LEAK not in response.model_dump_json()
    assert _tool(response, "semgrep").version == "1.190.0"
    assert _tool(response, "ruff").version == "0.17.8"


def test_commands_close_known_bypasses(tmp_path, tools):
    root = _write(tmp_path / "ws", {"-dash.py": "", "a.js": ""})
    tools.semgrep = _semgrep(root, ["-dash.py"])
    _run(root)
    ruff, semgrep = tools.calls[-2:]
    for option in ("--x-ignore-semgrepignore-files", "--disable-nosem", "--no-git-ignore", "--metrics=off"):
        assert option in semgrep
    assert semgrep[semgrep.index("--max-target-bytes") + 1] == "0"
    for option in ("--isolated", "--ignore-noqa", "--no-respect-gitignore"):
        assert option in ruff
    assert ruff[ruff.index("--") + 1:] == [str(root / "-dash.py")]
    # 작업 폴더에서 실행하면 푸시된 설정 파일을 읽을 수 있다
    assert all(root not in (cwd, *cwd.parents) for cwd in tools.cwds)


def test_ruff_is_not_started_without_python(tmp_path, tools):
    root = _write(tmp_path / "ws", {"a.js": "1"})
    tools.semgrep = _semgrep(root)
    tools.ruff = AssertionError("부르면 안 된다")
    assert _tool(_run(root), "ruff").status == "COMPLETED"


def test_every_file_goes_to_one_place(tmp_path, tools):
    root = _write(tmp_path / "ws", {
        "ok.py": "x = 1\n", "syntax.py": "def f(:\n", "enc.py": b"\xff\xfe", "slow.py": "x = 1\n",
        "script": "#!/bin/sh\n", "run.txt": "#!/usr/bin/python3\n", "README.MD": "# hi", "LICENSE": "MIT",
        "app.bin": b"\x7fELF\0\0", "a.js": "1", "b.js": "2", "page.svg": "<svg/>", "utf16.rb": b"a\0b\0",
    })
    tools.semgrep = _semgrep(
        root, ["ok.py", "syntax.py", "enc.py", "slow.py", "utf16.rb"],
        errors=[{"type": "Timeout", "level": "warn", "code": 2, "path": str(root / "slow.py")}],
    )
    tools.ruff = _ok([
        _ruff_item(root / "syntax.py", "invalid-syntax", 5), _ruff_item(root / "syntax.py", "invalid-syntax", 2),
        _ruff_item(root / "enc.py", "E902"),
    ])
    response = _run(root)
    assert response.analyzed == ["ok.py"]
    assert _reasons(response) == {
        "syntax.py": "PARSE_ERROR", "enc.py": "PARSE_ERROR", "slow.py": "PARSE_ERROR", "utf16.rb": "PARSE_ERROR",
        "script": "UNSUPPORTED_LANGUAGE", "run.txt": "UNSUPPORTED_LANGUAGE", "a.js": "UNSUPPORTED_LANGUAGE",
        "b.js": "UNSUPPORTED_LANGUAGE", "page.svg": "UNSUPPORTED_LANGUAGE",
        "README.MD": "NOT_CODE", "LICENSE": "NOT_CODE", "app.bin": "BINARY",
    }
    got = {(f.rule_id, f.path, f.start_line) for f in response.findings}
    assert got == {
        ("commissar.syntax.python", "syntax.py", 2),
        ("commissar.unreadable.python", "enc.py", None),
        ("commissar.not-analyzed.parse-error", "slow.py", None),
        ("commissar.not-analyzed.parse-error", "utf16.rb", None),
        ("commissar.not-analyzed.unsupported", "a.js", None),
        ("commissar.not-analyzed.unsupported", "page.svg", None),
        ("commissar.not-analyzed.unsupported", "script", None),
        ("commissar.not-analyzed.unsupported", "run.txt", None),
    }
    assert {(f.category.value, f.severity.value) for f in response.findings} == {("CONFIG", "MEDIUM")}


def test_strange_suffix_is_not_copied_to_text(tmp_path, tools):
    root = _write(tmp_path / "ws", {"a.[클릭]": "1"})
    tools.semgrep = _semgrep(root)
    (found,) = _run(root).findings
    assert "클릭" not in found.title + found.description + (found.remediation or "")


@pytest.mark.parametrize("head", [
    b"# -*- coding: utf-7 -*-\n", b"#!/usr/bin/python3\r\n# vim: set fileencoding=UTF_7 :\r\n",
    b"\xef\xbb\xbf# coding=unicode_escape\n",
])
def test_encoding_declaration_that_hides_code(tmp_path, tools, head):
    root = _write(tmp_path / "ws", {"a.py": head + b"# +AAo-import os\n"})
    tools.semgrep = _semgrep(root, ["a.py"])
    response = _run(root)
    assert _reasons(response) == {"a.py": "PARSE_ERROR"}
    assert [f.rule_id for f in response.findings] == ["commissar.unreadable.python"]


@pytest.mark.parametrize("head", [
    b"# -*- coding: utf-8 -*-\n", b"# coding: UTF_8\n", b"# coding: cp949\n", b"x = 1\ny = 2\n# coding: utf-7\n",
])
def test_ordinary_encoding_declaration_is_fine(tmp_path, tools, head):
    root = _write(tmp_path / "ws", {"a.py": head})
    tools.semgrep = _semgrep(root, ["a.py"])
    assert _run(root).analyzed == ["a.py"]


@pytest.mark.parametrize("kind", ["PartialParsing", ["PartialParsing", [{"path": "x"}]]])
def test_error_type_may_be_text_or_list(tmp_path, tools, kind):
    root = _write(tmp_path / "ws", {"a.js": "1"})
    tools.semgrep = _semgrep(root, ["a.js"], errors=[{"type": kind, "level": "warn", "path": str(root / "a.js")}])
    assert _reasons(_run(root)) == {"a.js": "PARSE_ERROR"}


OUTSIDE = str(Path(__file__).resolve())
FAILURES = [
    (ToolResult(None, b"", b"", True, False), "TIMEOUT", "P1_TOOL_TIMEOUT"),
    (ToolResult(None, b"", b"", False, True), "FAILED", "P1_TOOL_OUTPUT_LIMIT"),
    (ToolError("x"), "FAILED", "P1_TOOL_LAUNCH_ERROR"),
    (ToolResult(2, b"{}", b"", False, False), "FAILED", "P1_TOOL_EXIT_ERROR"),
    (ToolResult(0, b"not json", b"", False, False), "FAILED", "P1_TOOL_BAD_OUTPUT"),
    (_ok("text"), "FAILED", "P1_TOOL_BAD_OUTPUT"),
]


@pytest.mark.parametrize(("answer", "status", "code"), FAILURES)
def test_one_failed_tool_keeps_the_other(tmp_path, tools, answer, status, code):
    root = _write(tmp_path / "ws", {"a.py": "x", "b.js": "1", "README.md": "x"})
    good = _semgrep(root, ["a.py"], [_hit(root / "a.py")])

    tools.semgrep, tools.ruff = answer, _ok([_ruff_item(root / "a.py", "F401")])
    response = _run(root)
    assert (_tool(response, "semgrep").status, _tool(response, "semgrep").error_code) == (status, code)
    assert [f.rule_id for f in response.findings] == ["ruff.F401"]
    assert _reasons(response) == {"a.py": "PARSE_ERROR", "b.js": "PARSE_ERROR", "README.md": "NOT_CODE"}

    tools.semgrep, tools.ruff = good, answer
    response = _run(root)
    assert (_tool(response, "ruff").status, _tool(response, "ruff").error_code) == (status, code)
    assert {f.rule_id for f in response.findings} == {RULE, "commissar.not-analyzed.unsupported"}
    # 문법을 확인하지 못한 Python 은 검사했다고 하지 않는다
    assert _reasons(response)["a.py"] == "PARSE_ERROR"


@pytest.mark.parametrize(("change", "code"), [
    ({"results": [_hit(OUTSIDE)]}, "P1_TOOL_BAD_OUTPUT"),
    ({"unknown_rule": True}, "P1_TOOL_BAD_OUTPUT"),
    ({"meta": {}}, "P1_TOOL_BAD_OUTPUT"),
    ({"meta": {**META, "severity": "WARNING"}}, "P1_TOOL_BAD_OUTPUT"),
    ({"meta": {**META, "category": "TAMPERING"}}, "P1_TOOL_BAD_OUTPUT"),
    ({"paths": {"scanned": [OUTSIDE]}}, "P1_TOOL_BAD_OUTPUT"),
    ({"paths": {}}, "P1_TOOL_BAD_OUTPUT"),
    ({"errors": [{"type": "SemgrepError", "level": "warn"}]}, "P1_TOOL_REPORTED_ERROR"),
    ({"errors": [{"type": "Fatal", "level": "error", "path": OUTSIDE}]}, "P1_TOOL_REPORTED_ERROR"),
    ({"skipped_rules": ["x"]}, "P1_TOOL_REPORTED_ERROR"),
])
def test_semgrep_output_that_cannot_be_trusted(tmp_path, tools, change, code):
    root = _write(tmp_path / "ws", {"a.py": "x"})
    if "unknown_rule" in change:
        change = {"results": [_hit(root / "a.py", rule="other.rule")]}
    elif "meta" in change:
        change = {"results": [_hit(root / "a.py", meta=change["meta"])]}
    body = json.loads(_semgrep(root, ["a.py"]).stdout)
    tools.semgrep = _ok({**body, **change})
    response = _run(root)
    assert _tool(response, "semgrep").error_code == code
    assert response.findings == []


def test_limits_and_order(tmp_path, tools):
    root = _write(tmp_path / "ws", {"a.py": "x", "b.py": "x"})
    hits = [_hit(root / "b.py", line=n) for n in range(1, MAX_FINDINGS + 1)]
    advice = [_ruff_item(root / "a.py", "F401", n) for n in range(1, 101)]
    tools.semgrep, tools.ruff = _semgrep(root, ["a.py", "b.py"], hits[:10]), _ok(advice)
    response = _run(root)
    assert _tool(response, "ruff").findings_count == p1.MAX_ADVICE
    assert not response.truncated

    tools.semgrep = _semgrep(root, ["a.py", "b.py"], hits)
    first = _run(root)
    tools.semgrep, tools.ruff = _semgrep(root, ["b.py", "a.py"], hits[::-1]), _ok(advice[::-1])
    second = _run(root)
    assert first.truncated and len(first.findings) == MAX_FINDINGS
    assert {f.severity.value for f in first.findings} == {"MEDIUM"}  # 권고부터 버린다
    assert first.findings == second.findings


def _rules(folder: Path, *names: str) -> Path:
    body = "rules:\n" + "".join(f"  - id: {name}\n    languages: [python]\n" for name in names)
    return _write(folder, {"r.yaml": body})


def test_self_check_refuses_to_start(tmp_path, tools, caplog):
    with pytest.raises(p1.EngineStartError, match="규칙이 없습니다"):
        p1.Engine(_write(tmp_path / "none", {"a.txt": ""}))
    with pytest.raises(p1.EngineStartError, match="겹칩니다"):
        p1.Engine(_rules(tmp_path / "twice", RULE, RULE))
    with pytest.raises(p1.EngineStartError, match="commissar.sabotage.silent"):
        p1.Engine(_rules(tmp_path / "silent", RULE, "commissar.sabotage.silent"))
    # 엔진을 불러오는 쪽은 예외 문장을 지우므로 로그에 규칙 이름이 있어야 한다
    assert "commissar.sabotage.silent" in caplog.text
    tools.self_check = ToolResult(None, b"", b"", True, False)
    with pytest.raises(p1.EngineStartError, match="P1_TOOL_TIMEOUT"):
        p1.Engine(_rules(tmp_path / "slow", RULE))


def test_stage1_is_reported_as_missing(tmp_path, tools):
    root = _write(tmp_path / "ws", {"a.py": "x"})
    response = _run(root, Stage.STAGE1)
    assert {(t.name, t.status, t.error_code) for t in response.tools} == {
        ("gitleaks", "FAILED", "P1_NOT_IMPLEMENTED"), ("filetype", "FAILED", "P1_NOT_IMPLEMENTED"),
    }
    assert response.analyzed == []


def test_unreadable_workspace_is_an_error(tmp_path, tools):
    with pytest.raises(p1.WorkspaceReadError):
        p1.Engine().run(ScanJob(uuid4(), Stage.STAGE2, tmp_path / "missing", time.monotonic() + 5))


# ---- 나. 실제 도구 ----

real = pytest.mark.skipif(
    not (shutil.which("semgrep") and shutil.which("ruff")), reason="semgrep 과 ruff 가 설치되어 있지 않음",
)
BOMB = """import pytest
from datetime import date


def test_x():
    if date.today() > date(2027, 3, 1):{note}
        pytest.fail("x")
"""


@pytest.fixture(scope="module")
def real_engine():
    return p1.Engine()


@real
def test_real_rule_sample_is_exact(tmp_path, real_engine):
    root = tmp_path / "ws"
    shutil.copytree(p1.RULES_DIR, root)
    sample = root / "commissar-sabotage-date-trigger.py"
    lines = sample.read_text(encoding="utf-8").splitlines()
    expected = [n + 2 for n, line in enumerate(lines) if "# ruleid:" in line]
    found = [f.start_line for f in _run(root, engine=real_engine).findings if f.rule_id == RULE]
    assert found == expected and len(found) == 3


@real
def test_real_bypass_attempts_are_caught(tmp_path, real_engine):
    bomb = BOMB.format(note="")
    names = [
        "tests/t.py", "node_modules/a/n.py", ".venv/v.py", "build/b.py", "한글 이름.py", "-dash.py", ".hidden.py",
    ]
    root = _write(tmp_path / "ws", {
        **dict.fromkeys(names, bomb),
        "big.py": bomb + "# " + "x" * 1_010_000 + "\n",
        "nosem.py": BOMB.format(note="  # nosemgrep  # noqa"),
        ".semgrepignore": "*\n", ".gitignore": "*\n", "ruff.toml": 'exclude = ["*"]\n',
    })
    response = _run(root, engine=real_engine)
    expected = {*names, "big.py", "nosem.py"}
    assert {f.path for f in response.findings if f.rule_id == RULE} == expected
    assert expected <= set(response.analyzed)


@real
def test_real_unreadable_files_are_reported(tmp_path, real_engine):
    root = _write(tmp_path / "ws", {
        "broken.py": "def f(:\n  if\n", "garbage.py": b"\x01\x02)))(((\n", "utf16.py": BOMB.format(note="").encode("utf-16"),
        "hidden.py": b"# coding: utf-7\n# +AAo-import os\n", "tool": "print(1)\n", "a.js": "const x = ;",
    })
    response = _run(root, engine=real_engine)
    assert _reasons(response) == {
        "broken.py": "PARSE_ERROR", "garbage.py": "PARSE_ERROR", "utf16.py": "PARSE_ERROR", "hidden.py": "PARSE_ERROR",
        "tool": "UNSUPPORTED_LANGUAGE", "a.js": "UNSUPPORTED_LANGUAGE",
    }
    assert {f.path for f in response.findings if f.severity.value == "MEDIUM"} == set(_reasons(response))


@real
def test_real_broken_rule_stops_the_engine(tmp_path):
    rules = tmp_path / "rules"
    shutil.copytree(p1.RULES_DIR, rules)
    _write(rules, {"bad.yaml": (
        "rules:\n  - id: commissar.sabotage.bad\n    languages: [python]\n    severity: WARNING\n"
        "    message: m\n    pattern: 'if (:'\n"
    )})
    with pytest.raises(p1.EngineStartError, match="commissar.sabotage.bad"):
        p1.Engine(rules)

# END OF test_p1_engine.py
