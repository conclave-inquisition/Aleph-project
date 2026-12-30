"""묶음 검증·풀기와 대기 상태 전환. DB 없이 돈다."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import stat
import tarfile
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from core.app.bundle import (
    MANIFEST_NAME,
    BundleError,
    BundleLimits,
    BundleWaitRegistry,
    accept_bundle,
    bundle_limits,
    bundle_mode,
    claim_bundle_run,
    finalize_queued_run,
    purge_workspace_root,
    remove_run_dir,
    run_dir_path,
)

HEAD = "ab" * 20
CONTENT = b"print('ok')\n"
MARKER = b"MARKER-VALUE"


@pytest.fixture
def workspace(tmp_path: Path):
    root = tmp_path / "ws"
    root.mkdir()
    run_id = uuid4()
    dest = root / str(run_id)
    dest.mkdir()
    try:
        yield root, run_id, dest
    finally:
        remove_run_dir(root, run_id)


def _assert_mode(path: Path, expected: int) -> None:
    """리눅스는 정확한 권한을 본다. Windows 는 권한 비트가 없어 파일의 읽기 전용 표시만 본다."""
    mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "nt":
        if path.is_file() and not (expected & stat.S_IWUSR):
            assert not (mode & stat.S_IWRITE)
        return
    assert mode == expected


def _info(
    name: str, size: int, kind: bytes = tarfile.REGTYPE, linkname: str = ""
) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = 0o644
    info.type = kind
    info.linkname = linkname
    return info


def _pack(entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w|gz") as tf:
        for info, data in entries:
            tf.addfile(info, None if data is None else io.BytesIO(data))
    return buf.getvalue()


def _manifest(
    files: list[tuple[str, bytes]],
    deleted: list[str],
    head: str = HEAD,
    sha: dict[str, str] | None = None,
    size: dict[str, int] | None = None,
) -> tuple[tarfile.TarInfo, bytes]:
    sha = sha or {}
    size = size or {}
    payload = {
        "bundle_version": "1",
        "head_sha": head,
        "files": [
            {
                "path": path,
                "sha256": sha.get(path, hashlib.sha256(data).hexdigest()),
                "size": size.get(path, len(data)),
            }
            for path, data in files
        ],
        "deleted": deleted,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _info(MANIFEST_NAME, len(raw)), raw


def _file(path: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    return _info(path, len(data)), data


def _accept(
    dest: Path,
    body: bytes,
    changed: list[str],
    limits: BundleLimits | None = None,
    header: str | None = None,
) -> str:
    return accept_bundle(body, dest, HEAD, changed, header, limits or BundleLimits())


def _raises(
    dest: Path,
    body: bytes,
    changed: list[str],
    code: str,
    limits: BundleLimits | None = None,
) -> None:
    with pytest.raises(BundleError) as caught:
        _accept(dest, body, changed, limits)
    err = caught.value
    assert err.code == code
    assert str(err) == code
    assert "MARKER" not in str(err)
    assert args_have_no_marker(err)


def args_have_no_marker(err: BundleError) -> bool:
    blob = " ".join(str(item) for item in err.args)
    assert "MARKER" not in blob
    assert "evil" not in blob
    assert "/etc" not in blob
    return True


def test_extracts_files_and_skips_manifest(workspace) -> None:
    _root, _run_id, dest = workspace
    deleted = "old/config.yml"
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], [deleted]),
            _file("src/app.py", CONTENT),
        ]
    )
    digest = _accept(
        dest,
        body,
        ["src/app.py", deleted],
        header=hashlib.sha256(body).hexdigest().upper(),
    )
    assert digest == hashlib.sha256(body).hexdigest()
    extracted = dest / "src" / "app.py"
    assert extracted.read_bytes() == CONTENT
    assert (
        hashlib.sha256(extracted.read_bytes()).hexdigest()
        == hashlib.sha256(CONTENT).hexdigest()
    )
    _assert_mode(extracted, 0o400)
    _assert_mode(dest / "src", 0o500)
    _assert_mode(dest, 0o500)
    assert not (dest / MANIFEST_NAME).exists()
    assert not (dest / "old").exists()


@pytest.mark.parametrize(
    "path",
    ["../evil", "/etc/x", "a/../../b", ".git/config"],
)
def test_rejects_bad_paths(workspace, tmp_path: Path, path: str) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([(path, MARKER)], []),
            _file(path, MARKER),
        ]
    )
    _raises(dest, body, [path], "BUNDLE_BAD_ENTRY")
    assert not (tmp_path / "evil").exists()
    assert not (tmp_path / "b").exists()
    assert not Path("/etc/x").exists()
    assert list(dest.iterdir()) == []


@pytest.mark.parametrize(
    ("kind", "linkname"),
    [
        (tarfile.SYMTYPE, "../evil"),
        (tarfile.LNKTYPE, "src/app.py"),
        (tarfile.CHRTYPE, ""),
        (tarfile.FIFOTYPE, ""),
    ],
)
def test_rejects_special_members(workspace, kind: bytes, linkname: str) -> None:
    _root, _run_id, dest = workspace
    name = "special.bin"
    info = _info(name, 0, kind, linkname)
    if kind == tarfile.CHRTYPE:
        info.devmajor = 1
        info.devminor = 3
    body = _pack(
        [
            _manifest([(name, b"")], []),
            (info, None),
        ]
    )
    _raises(dest, body, [name], "BUNDLE_BAD_ENTRY")
    assert list(dest.iterdir()) == []


def test_rejects_duplicate_path(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], []),
            _file("src/app.py", CONTENT),
            _file("src/app.py", CONTENT),
        ]
    )
    _raises(dest, body, ["src/app.py"], "BUNDLE_BAD_ENTRY")
    assert list(dest.iterdir()) == []


def test_rejects_missing_manifest(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack([_file("src/app.py", MARKER)])
    _raises(dest, body, ["src/app.py"], "BUNDLE_BAD_ARCHIVE")


def test_rejects_manifest_not_first(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _file("src/app.py", CONTENT),
            _manifest([("src/app.py", CONTENT)], []),
        ]
    )
    _raises(dest, body, ["src/app.py"], "BUNDLE_BAD_ARCHIVE")


def test_rejects_head_sha_mismatch(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], [], head="cd" * 20),
            _file("src/app.py", CONTENT),
        ]
    )
    _raises(dest, body, ["src/app.py"], "BUNDLE_MANIFEST_MISMATCH")


def test_rejects_extra_changed_file(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT), ("extra.py", MARKER)], []),
            _file("src/app.py", CONTENT),
            _file("extra.py", MARKER),
        ]
    )
    _raises(dest, body, ["src/app.py"], "BUNDLE_MANIFEST_MISMATCH")


def test_rejects_missing_changed_file(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], []),
            _file("src/app.py", CONTENT),
        ]
    )
    _raises(dest, body, ["src/app.py", "missing.py"], "BUNDLE_MANIFEST_MISMATCH")


def test_rejects_sha256_mismatch(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], [], sha={"src/app.py": "0" * 64}),
            _file("src/app.py", CONTENT),
        ]
    )
    _raises(dest, body, ["src/app.py"], "BUNDLE_HASH_MISMATCH")
    assert list(dest.iterdir()) == []


def test_rejects_header_sha_mismatch(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([("src/app.py", CONTENT)], []),
            _file("src/app.py", CONTENT),
        ]
    )
    with pytest.raises(BundleError) as caught:
        _accept(dest, body, ["src/app.py"], header="ab" * 32)
    assert caught.value.code == "BUNDLE_HASH_MISMATCH"
    assert "src/app.py" not in str(caught.value)


def test_rejects_file_over_one_mib(workspace) -> None:
    _root, _run_id, dest = workspace
    data = b"a" * (1024 * 1024 + 1)
    body = _pack(
        [
            _manifest([("big.bin", data)], []),
            _file("big.bin", data),
        ]
    )
    _raises(dest, body, ["big.bin"], "BUNDLE_TOO_LARGE")


def test_rejects_too_many_files(workspace) -> None:
    _root, _run_id, dest = workspace
    body = _pack(
        [
            _manifest([], ["a.txt", "b.txt"]),
        ]
    )
    _raises(
        dest, body, ["a.txt", "b.txt"], "BUNDLE_TOO_LARGE", BundleLimits(max_files=1)
    )


def test_rejects_uncompressed_bomb(workspace) -> None:
    _root, _run_id, dest = workspace
    data = b"\0" * 8000
    body = _pack(
        [
            _manifest([("zeros.bin", data)], []),
            _file("zeros.bin", data),
        ]
    )
    assert len(body) < len(data)
    _raises(
        dest, body, ["zeros.bin"], "BUNDLE_TOO_LARGE", BundleLimits(max_unpacked=500)
    )


def test_rejects_broken_gzip(workspace) -> None:
    _root, _run_id, dest = workspace
    _raises(dest, b"not-gzip-MARKER", ["src/app.py"], "BUNDLE_BAD_ARCHIVE")


def test_default_limits_and_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "COMMISSAR_BUNDLE_MODE",
        "GATE_BUNDLE_MAX_BYTES",
        "GATE_BUNDLE_MAX_UNPACKED_BYTES",
        "GATE_BUNDLE_MAX_FILES",
        "GATE_BUNDLE_MAX_FILE_BYTES",
        "GATE_BUNDLE_MAX_PATH_BYTES",
        "GATE_BUNDLE_WAIT_SECONDS",
        "COMMISSAR_WORKSPACE_ROOT",
    ):
        monkeypatch.delenv(name, raising=False)
    assert bundle_mode() == "off"
    limits = bundle_limits()
    assert limits.max_compressed == 5 * 1024 * 1024
    assert limits.max_unpacked == 20 * 1024 * 1024
    assert limits.max_files == 500
    assert limits.max_file_bytes == 1 * 1024 * 1024
    assert limits.max_path_bytes == 400
    assert limits.wait_seconds == 60
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    assert bundle_mode() == "required"
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "on")
    with pytest.raises(RuntimeError):
        bundle_mode()
    monkeypatch.setenv("GATE_BUNDLE_MAX_BYTES", "nope")
    with pytest.raises(RuntimeError):
        bundle_limits()


def test_purge_removes_only_run_dirs_and_does_not_follow_links(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    link = root / "jump"
    link.symlink_to(outside, target_is_directory=True)
    note = root / "notes"
    note.mkdir()
    (note / "stay.txt").write_text("stay", encoding="utf-8")
    run_id = uuid4()
    run_dir = root / str(run_id)
    run_dir.mkdir()
    (run_dir / "gone.txt").write_text("gone", encoding="utf-8")
    assert purge_workspace_root(root) == 2
    assert not link.exists()
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert (note / "stay.txt").exists()
    assert not run_dir.exists()


class _Db:
    def __init__(self, status: str | None) -> None:
        self.status = status
        self.events: list[tuple] = []
        self.error_code: str | None = None

    async def get_status(self, run_id: UUID) -> str | None:
        self.events.append(("status", run_id))
        return self.status

    async def claim_running(self, run_id: UUID) -> bool:
        self.events.append(("claim", run_id))
        if self.status == "QUEUED":
            self.status = "RUNNING"
            return True
        return False

    async def finalize_if_queued(
        self, run_id: UUID, error_code: str, run_status: str
    ) -> bool:
        self.events.append(("finalize", run_id, error_code, run_status))
        if self.status == "QUEUED":
            self.status = run_status
            self.error_code = error_code
            return True
        return False


def _registry(db: _Db, clock: dict[str, float], wait: int = 60) -> BundleWaitRegistry:
    return BundleWaitRegistry(
        get_status=db.get_status,
        claim_running=db.claim_running,
        finalize_if_queued=db.finalize_if_queued,
        wait_seconds=wait,
        clock=lambda: clock["t"],
    )


def test_admit_rejects_before_signature_without_touching_run() -> None:
    async def check(too_large: bool, signature_ok: bool, status: int) -> None:
        db = _Db("QUEUED")
        reg = _registry(db, {"t": 0.0})
        run_id = uuid4()
        reg.register(run_id)
        assert (
            await reg.admit_put(
                run_id, body_too_large=too_large, signature_ok=signature_ok
            )
            == status
        )
        assert db.events == []
        assert db.status == "QUEUED"

    asyncio.run(check(True, True, 413))
    asyncio.run(check(False, False, 401))


def test_admit_404_and_409() -> None:
    async def check() -> None:
        missing = _Db(None)
        reg = _registry(missing, {"t": 0.0})
        run_id = uuid4()
        assert (
            await reg.admit_put(run_id, body_too_large=False, signature_ok=True) == 404
        )
        assert missing.events == [("status", run_id)]
        assert not any(event[0] == "finalize" for event in missing.events)

        busy = _Db("RUNNING")
        reg = _registry(busy, {"t": 0.0})
        assert (
            await reg.admit_put(run_id, body_too_large=False, signature_ok=True) == 409
        )
        assert busy.error_code is None

        waiting = _Db("QUEUED")
        reg = _registry(waiting, {"t": 0.0})
        assert (
            await reg.admit_put(run_id, body_too_large=False, signature_ok=True) is None
        )

    asyncio.run(check())


def test_put_and_timer_race() -> None:
    async def check() -> None:
        run_id = uuid4()
        clock = {"t": 0.0}
        first = _Db("QUEUED")
        reg = _registry(first, clock)
        reg.register(run_id)
        assert await reg.accept_for_scan(run_id) == 202
        assert first.status == "RUNNING"
        clock["t"] = 60.0
        assert await reg.expire_due() == []
        assert first.error_code is None
        assert first.status == "RUNNING"

        clock = {"t": 0.0}
        second = _Db("QUEUED")
        reg = _registry(second, clock)
        reg.register(run_id)
        clock["t"] = 60.0
        assert await reg.expire_due() == [run_id]
        assert second.status == "TIMEOUT"
        assert second.error_code == "BUNDLE_TIMEOUT"
        assert await reg.accept_for_scan(run_id) == 409
        assert second.status == "TIMEOUT"

        clock = {"t": 0.0}
        third = _Db("QUEUED")
        reg = _registry(third, clock)
        reg.register(run_id)
        assert await reg.reject_bundle(run_id, "BUNDLE_BAD_ENTRY") == 400
        assert third.status == "FAILED"
        assert third.error_code == "BUNDLE_BAD_ENTRY"
        clock["t"] = 60.0
        assert await reg.expire_due() == []
        assert third.status == "FAILED"

    asyncio.run(check())


def test_restart_closes_only_queued() -> None:
    async def check() -> None:
        queued = uuid4()
        running = uuid4()
        db = _Db("QUEUED")

        async def finalize(run_id: UUID, error_code: str, run_status: str) -> bool:
            db.events.append((run_id, error_code, run_status))
            return run_id == queued

        reg = BundleWaitRegistry(
            get_status=db.get_status,
            claim_running=db.claim_running,
            finalize_if_queued=finalize,
            clock=lambda: 0.0,
        )
        ended = await reg.close_restart([queued, running])
        assert ended == [queued]
        assert db.events == [
            (queued, "BUNDLE_TIMEOUT", "TIMEOUT"),
            (running, "BUNDLE_TIMEOUT", "TIMEOUT"),
        ]

    asyncio.run(check())


class _Sql:
    def __init__(self, queued: bool = True, with_request: bool = True) -> None:
        self.queued = queued
        self.with_request = with_request
        self.calls: list[tuple[str, str, tuple]] = []
        self.run_id = uuid4()
        self.request_id = uuid4()
        self.correlation_id = uuid4()

    async def fetchrow(self, sql: str, *args: object):
        self.calls.append(("fetchrow", sql, args))
        if "UPDATE analysis_runs" in sql:
            assert "run_status='QUEUED'" in sql
            if not self.queued:
                return None
            self.queued = False
            return {
                "run_id": self.run_id,
                "request_id": self.request_id,
                "correlation_id": self.correlation_id,
            }
        if "code_gate_requests" in sql:
            if not self.with_request:
                return None
            return {
                "request_id": self.request_id,
                "correlation_id": self.correlation_id,
                "repository_full_name": "example-owner/qa-dummy",
                "head_sha": HEAD,
                "source_ref": "refs/heads/main",
                "scm_provider": "GITEA",
                "ci_provider": "GITEA_HOOK",
                "gate_stage": "PRE_MERGE",
                "policy_version": "1.2.3",
                "initiator_username": "dev01",
            }
        raise AssertionError(sql)

    async def fetchval(self, sql: str, *args: object):
        self.calls.append(("fetchval", sql, args))
        if "UPDATE analysis_runs" in sql:
            assert "run_status='QUEUED'" in sql
            if not self.queued:
                return None
            self.queued = False
            return args[0] if args else self.run_id
        return uuid4()

    async def execute(self, sql: str, *args: object) -> None:
        self.calls.append(("execute", sql, args))


def test_claim_updates_only_queued() -> None:
    async def check() -> None:
        lost = _Sql(queued=False)
        assert await claim_bundle_run(lost, lost.run_id) is False
        assert len(lost.calls) == 1
        assert "RUNNING" in lost.calls[0][1]
        won = _Sql(queued=True)
        assert await claim_bundle_run(won, won.run_id) is True

    asyncio.run(check())


def test_finalize_queued_writes_decision_without_rebuilding_request() -> None:
    async def check() -> None:
        lost = _Sql(queued=False)
        assert (
            await finalize_queued_run(
                lost, lost.run_id, error_code="BUNDLE_TIMEOUT", run_status="TIMEOUT"
            )
            is False
        )
        assert all("INSERT" not in call[1] for call in lost.calls)

        won = _Sql(queued=True)
        assert (
            await finalize_queued_run(
                won, won.run_id, error_code="BUNDLE_TIMEOUT", run_status="TIMEOUT"
            )
            is True
        )
        text = "\n".join(call[1] for call in won.calls)
        assert "policy_decisions" in text
        assert "audit_events" in text
        assert "integration_deliveries" in text
        assert "auth_method" not in text
        assert "authentication" not in text
        reasons = next(
            call[2][3]
            for call in won.calls
            if call[0] == "fetchval" and "policy_decisions" in call[1]
        )
        assert json.loads(reasons) == ["BUNDLE_TIMEOUT"]
        attrs = next(
            call[2][7]
            for call in won.calls
            if call[0] == "fetchval" and "audit_events" in call[1]
        )
        parsed = json.loads(attrs)
        assert parsed["error_code"] == "BUNDLE_TIMEOUT"
        assert parsed["reasons"] == "BUNDLE_TIMEOUT"
        assert "MARKER" not in attrs
        systems = [call[2][1] for call in won.calls if call[0] == "execute"]
        assert systems == ["WAZUH", "SHUFFLE"]

        bare = _Sql(queued=True, with_request=False)
        assert (
            await finalize_queued_run(
                bare, bare.run_id, error_code="BUNDLE_BAD_ENTRY", run_status="FAILED"
            )
            is True
        )
        joined = "\n".join(repr(call[2]) for call in bare.calls)
        assert "auth_method" not in joined
        assert "authentication" not in joined

    asyncio.run(check())


@pytest.mark.skipif(
    os.environ.get("COMMISSAR_TEST_PG", "") == "", reason="COMMISSAR_TEST_PG 없음"
)
def test_optional_postgres_scenarios() -> None:
    pytest.skip("PostgreSQL 통합은 엔드포인트 연결 뒤에 실행한다")


def test_run_dir_path_accepts_only_uuid_directly_under_root(tmp_path: Path) -> None:
    run_id = uuid4()
    path = run_dir_path(tmp_path, run_id)
    assert path is not None and path.name == str(run_id)
    assert path.parent == Path(os.path.realpath(tmp_path))
    assert run_dir_path(tmp_path, str(run_id).upper()) == path
    for bad in ("../x", "..", "", "a/b", "/etc", str(run_id) + "/..", None):
        assert run_dir_path(tmp_path, bad) is None


def test_remove_run_dir_ignores_non_uuid_and_files(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    root = tmp_path / "ws"
    root.mkdir()
    remove_run_dir(root, "../outside")  # type: ignore[arg-type]
    assert (outside / "keep.txt").exists()
    run_id = uuid4()
    (root / str(run_id)).write_text("file", encoding="utf-8")
    remove_run_dir(root, run_id)
    assert (root / str(run_id)).exists()
