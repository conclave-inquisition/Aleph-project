"""gate_cli 묶음. 임시 git 저장소와 가짜 Core. 기존 시험 파일은 건드리지 않는다."""
from __future__ import annotations

import gzip
import hashlib
import hmac
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import tarfile
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from core.app.bundle import BundleLimits, accept_bundle

SECRET = b"unit-test-secret"
RUN = "11111111-1111-1111-1111-111111111111"
ZERO = "0" * 40
MARKER = "UNIQUE_CONTENT_XYZ"


def _load():
    path = Path(__file__).resolve().parents[1] / "core" / "gate_cli" / "gate_cli.py"
    spec = importlib.util.spec_from_file_location("commissar_gate_cli", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = _load()


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Dev",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
    })
    result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, check=False)
    if check and result.returncode != 0:
        raise AssertionError(result.stderr.decode())
    return result


def _init(path: Path) -> None:
    path.mkdir(parents=True)
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.email", "dev@example.com")
    _git(path, "config", "user.name", "Dev")
    _git(path, "config", "commit.gpgsign", "false")


def _commit(path: Path, files: dict[str, bytes], message: str) -> str:
    for name, data in files.items():
        dest = path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        _git(path, "add", "--", name)
    _git(path, "commit", "-qm", message)
    return _git(path, "rev-parse", "HEAD").stdout.decode().strip()


def _head(path: Path) -> str:
    return _git(path, "rev-parse", "HEAD").stdout.decode().strip()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _raw(self) -> bytes:
        size = int(self.headers.get("Content-Length") or "0")
        return self.rfile.read(size) if size else b""

    def _send(self, code: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authed(self, body: bytes) -> bool:
        ts = self.headers.get("X-CodeGate-Timestamp", "")
        sig = self.headers.get("X-CodeGate-Signature", "")
        expect = hmac.new(
            SECRET, f"{ts}\n{self.command}\n{self.path}\n".encode() + body, hashlib.sha256,
        ).hexdigest()
        if self.path == "/":
            self._send(404, {"detail": "nope"})
            return False
        if not hmac.compare_digest(expect, sig.lower()):
            self.server.bad_sig += 1  # type: ignore[attr-defined]
            self._send(401, {"detail": "BADSIG"})
            return False
        return True

    def do_POST(self) -> None:
        body = self._raw()
        if not self._authed(body):
            return
        self.server.scans.append(json.loads(body.decode()))  # type: ignore[attr-defined]
        payload: dict[str, object] = {"run_id": RUN, "status": "QUEUED"}
        if self.server.mode != "off":  # type: ignore[attr-defined]
            payload["bundle_required"] = True
            payload["bundle_upload"] = f"/api/v1/code-gate/runs/{RUN}/bundle"
        self._send(202, payload)

    def do_PUT(self) -> None:
        body = self._raw()
        if not self._authed(body):
            return
        self.server.puts.append({  # type: ignore[attr-defined]
            "body": body,
            "type": self.headers.get("Content-Type", ""),
            "sha": self.headers.get("X-CodeGate-Bundle-SHA256", ""),
            "path": self.path,
        })
        if self.server.mode == "bad":  # type: ignore[attr-defined]
            self._send(400, {"detail": "BUNDLE_BAD_ENTRY", "leak": MARKER})
            return
        self._send(202, {"status": "RUNNING"})

    def do_GET(self) -> None:
        if not self._authed(self._raw()):
            return
        self._send(200, {"decision": "PASS", "reasons": []})


class _Quiet(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        return


class _Core:
    def __init__(self, mode: str) -> None:
        self.httpd = _Quiet(("127.0.0.1", 0), _Handler)
        self.httpd.mode = mode  # type: ignore[attr-defined]
        self.httpd.scans = []  # type: ignore[attr-defined]
        self.httpd.puts = []  # type: ignore[attr-defined]
        self.httpd.bad_sig = 0  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def scans(self) -> list[dict[str, object]]:
        return self.httpd.scans  # type: ignore[attr-defined]

    @property
    def puts(self) -> list[dict[str, object]]:
        return self.httpd.puts  # type: ignore[attr-defined]

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def _env_file(path: Path) -> None:
    path.write_text("GATE_HMAC_SECRET=unit-test-secret\n", encoding="utf-8")


def _drive(monkeypatch: pytest.MonkeyPatch, repo: Path, old: str, new: str, ref: str, url: str, extra: dict[str, str] | None = None) -> int:
    envf = repo / "gate.env"
    _env_file(envf)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GATE_ENV_FILE", str(envf))
    monkeypatch.setenv("GATE_API_URL", url)
    monkeypatch.setenv("GITEA_PUSHER_NAME", "dev01")
    for key, value in (extra or {}).items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(gate.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(gate.sys, "stdin", io.StringIO(f"{old} {new} {ref}\n"))
    return gate.main()


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _manifest(blob: bytes) -> dict[str, object]:
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz, tarfile.open(fileobj=gz, mode="r|") as tf:
        member = tf.next()
        assert member is not None and member.name == ".commissar-bundle.json"
        assert member.mtime == 0 and member.uid == 0 and member.gid == 0 and member.mode == 0o644
        raw = tf.extractfile(member)
        assert raw is not None
        return json.loads(raw.read().decode())


@pytest.mark.skipif(os.name == "nt", reason="sh 훅·심볼릭 링크는 리눅스(CI)에서만 시험")
def test_hook_bundle_passes_accept_and_is_stable(tmp_path: Path) -> None:
    """pre-receive 훅이 cat-file 로 묶고, 그 바이트가 accept_bundle 을 통과한다."""
    core = _Core("bundle")
    try:
        bare = tmp_path / "bare.git"
        work = tmp_path / "work"
        _git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
        envf = tmp_path / "gate.env"
        _env_file(envf)
        gate_path = Path(gate.__file__)
        hook = bare / "hooks" / "pre-receive"
        hook.write_text(textwrap.dedent(f"""\
            #!/bin/sh
            export GATE_ENV_FILE={envf}
            export GATE_API_URL={core.url}
            export GITEA_PUSHER_NAME=dev01
            exec {sys.executable} {gate_path}
        """), encoding="utf-8")
        hook.chmod(0o755)
        _init(work)
        _commit(work, {"a.py": b"v1\n", "b.py": b"gone\n"}, "first")
        (work / "link").symlink_to("tgt")
        _git(work, "add", "--", "link")
        _git(work, "commit", "-qm", "link")
        (work / "a.py").write_bytes(b"v2\n")
        (work / "b.py").unlink()
        _git(work, "add", "-A")
        _git(work, "commit", "-qm", "edit")
        head = _head(work)
        pushed = _git(work, "-c", "protocol.file.allow=always", "push", str(bare), "HEAD:refs/heads/main", check=False)
        assert pushed.returncode == 0, pushed.stderr.decode()
        assert core.httpd.bad_sig == 0  # type: ignore[attr-defined]
        assert len(core.puts) == 1
        put = core.puts[0]
        assert str(put["type"]).split(";", 1)[0].strip().lower() == "application/gzip"
        assert put["path"] == f"/api/v1/code-gate/runs/{RUN}/bundle"
        body = put["body"]
        assert isinstance(body, bytes)
        assert put["sha"] == hashlib.sha256(body).hexdigest()
        scan = core.scans[0]
        revision = scan["revision"]
        assert isinstance(revision, dict)
        changed = revision["changed_files"]
        assert isinstance(changed, list)
        assert revision["head_sha"] == head
        doc = _manifest(body)
        assert doc["head_sha"] == head
        names = {item["path"] for item in doc["files"]}  # type: ignore[index]
        assert names | set(doc["deleted"]) == set(changed)  # type: ignore[arg-type]
        assert "b.py" in doc["deleted"]
        dest = tmp_path / "out"
        dest.mkdir()
        accept_bundle(body, dest, str(revision["head_sha"]), changed, str(put["sha"]), BundleLimits())
        assert (dest / "a.py").read_bytes() == b"v2\n"
        assert (dest / "link").read_bytes() == b"tgt"
        assert not (dest / "b.py").exists()
        assert not (dest / ".commissar-bundle.json").exists()
        again = os.getcwd()
        os.chdir(work)
        try:
            packed = gate.build_bundle({}, head, [str(item) for item in changed])
            assert packed == body
            assert gate.build_bundle({}, head, [str(item) for item in changed]) == packed
        finally:
            os.chdir(again)
    finally:
        core.stop()


def test_submodule_refuses_before_tempfile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    _commit(repo, {"a.py": b"x\n"}, "base")
    sha = _head(repo)
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/mod")
    _git(repo, "commit", "-qm", "sub")
    head = _head(repo)
    created: list[str] = []
    real = gate.tempfile.NamedTemporaryFile

    def spy(*args: object, **kwargs: object):
        created.append(str(kwargs.get("prefix", "")))
        return real(*args, **kwargs)

    monkeypatch.chdir(repo)
    monkeypatch.setattr(gate.tempfile, "NamedTemporaryFile", spy)
    with pytest.raises(gate.BundleRefuse) as err:
        gate.build_bundle({}, head, ["vendor/mod"])
    assert "서브모듈" in str(err.value)
    assert created == []


def test_off_mode_does_not_upload(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    head = _commit(repo, {"a.py": b"v\n"}, "one")
    core = _Core("off")
    try:
        assert _drive(monkeypatch, repo, ZERO, head, "refs/heads/main", core.url) == 0
        assert core.puts == []
        assert "bundle_required" not in json.dumps(core.scans)
    finally:
        core.stop()


def test_put_error_prints_code_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    head = _commit(repo, {"a.py": MARKER.encode()}, "one")
    core = _Core("bad")
    try:
        with pytest.raises(SystemExit) as err:
            _drive(monkeypatch, repo, ZERO, head, "refs/heads/main", core.url)
        assert err.value.code == 1
        text = capfd.readouterr().err
        assert "BUNDLE_BAD_ENTRY" in text
        assert MARKER not in text
        assert len(core.puts) == 1
    finally:
        core.stop()


def test_core_down_rejects(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    head = _commit(repo, {"a.py": b"v\n"}, "one")
    url = f"http://127.0.0.1:{_closed_port()}"
    with pytest.raises(SystemExit) as err:
        _drive(monkeypatch, repo, ZERO, head, "refs/heads/main", url)
    assert err.value.code == 1
    assert "연결할 수 없습니다" in capfd.readouterr().err


@pytest.mark.parametrize(("extra", "files", "needle"), [
    ({"GATE_BUNDLE_MAX_FILE_BYTES": "8"}, {"a.py": MARKER.encode()}, "파일 하나"),
    ({"GATE_BUNDLE_MAX_BYTES": "40"}, {"a.py": b"hello\n"}, "압축한 묶음"),
    ({"GATE_BUNDLE_MAX_PATH_BYTES": "3"}, {"abcd": b"z"}, "경로가"),
    ({"GATE_BUNDLE_MAX_UNPACKED_BYTES": "8"}, {"a.py": b"hello-unpacked\n"}, "풀린 묶음"),
    ({"GATE_BUNDLE_MAX_FILES": "1"}, {"a.py": b"a", "b.py": b"b"}, "바뀐 파일"),
])
def test_over_limit_does_not_put(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str], extra: dict[str, str], files: dict[str, bytes], needle: str) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    head = _commit(repo, files, "one")
    core = _Core("bundle")
    try:
        with pytest.raises(SystemExit) as err:
            _drive(monkeypatch, repo, ZERO, head, "refs/heads/main", core.url, extra)
        assert err.value.code == 1
        text = capfd.readouterr().err
        assert needle in text
        assert MARKER not in text
        assert core.puts == []
        assert core.scans
    finally:
        core.stop()


def test_new_branch_first_push(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init(repo)
    base = _commit(repo, {"base.txt": b"base\n"}, "base")
    (repo / "feat.py").write_bytes(b"feat\n")
    _git(repo, "add", "--", "feat.py")
    _git(repo, "commit", "-qm", "feat")
    feat = _head(repo)
    _git(repo, "update-ref", "refs/heads/main", base)
    core = _Core("bundle")
    try:
        assert _drive(monkeypatch, repo, ZERO, feat, "refs/heads/feature", core.url) == 0
        body = core.puts[0]["body"]
        assert isinstance(body, bytes)
        revision = core.scans[0]["revision"]
        assert isinstance(revision, dict)
        changed = revision["changed_files"]
        assert changed == ["feat.py"]
        dest = tmp_path / "out"
        dest.mkdir()
        accept_bundle(body, dest, feat, changed, str(core.puts[0]["sha"]), BundleLimits())
        assert (dest / "feat.py").read_bytes() == b"feat\n"
    finally:
        core.stop()

def test_non_ascii_and_special_paths_are_bundled(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """한글·공백·글롭 문자 경로가 '삭제'로 잘못 분류되어 검사에서 빠지지 않는다."""
    repo = tmp_path / "repo"
    _init(repo)
    names = {"한글 파일.py": MARKER.encode(), "dir/a b[1].py": b"x\n"}
    if os.name != "nt":  # Windows 는 파일 이름에 * 를 쓸 수 없다
        names["star*.txt"] = b"s\n"
    head = _commit(repo, names, "one")
    core = _Core("bundle")
    try:
        assert _drive(monkeypatch, repo, ZERO, head, "refs/heads/main", core.url) == 0
        changed = core.scans[0]["revision"]["changed_files"]  # type: ignore[index]
        assert sorted(changed) == sorted(names)
        body = core.puts[0]["body"]
        doc = _manifest(body)  # type: ignore[arg-type]
        assert doc["deleted"] == []
        assert {item["path"] for item in doc["files"]} == set(names)  # type: ignore[index]
        dest = tmp_path / "out"
        dest.mkdir()
        accept_bundle(body, dest, head, changed, str(core.puts[0]["sha"]), BundleLimits())  # type: ignore[arg-type]
        assert (dest / "한글 파일.py").read_bytes() == MARKER.encode()
    finally:
        core.stop()


def test_unreadable_path_is_refused_not_deleted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """파일 종류 확인이 실패하면 삭제로 넘기지 않고 거부한다(Fail-Closed)."""
    repo = tmp_path / "repo"
    _init(repo)
    head = _commit(repo, {"a.py": b"x\n"}, "one")
    monkeypatch.chdir(repo)
    real = gate._git_raw

    def broken(args):
        if args and args[0] == "ls-tree":
            return subprocess.CompletedProcess(args, 128, b"", b"")
        return real(args)

    monkeypatch.setattr(gate, "_git_raw", broken)
    with pytest.raises(gate.BundleRefuse):
        gate.build_bundle({}, head, ["a.py"])

# END OF test_gate_cli_bundle.py
