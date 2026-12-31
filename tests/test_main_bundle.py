"""scan/PUT 묶음 흐름. DB 없이 가짜 연결로 돈다. 기존 시험 파일은 건드리지 않는다."""
from __future__ import annotations

import asyncio
import functools
import json
import threading
from pathlib import Path
from uuid import uuid4

import pytest

from core.app import main
from core.app.bundle import BundleError, BundleWaitRegistry
from core.app.main import S, expire_waiting_bundles, put_bundle, scan


def _sync(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return asyncio.run(fn(*args, **kwargs))
    return wrapper


class Headers(dict):
    def get(self, key, default=None):
        for name, value in self.items():
            if str(name).lower() == str(key).lower():
                return value
        return default


class _URL:
    def __init__(self, path: str) -> None:
        self.path = path


class FakeRequest:
    def __init__(self, method: str, path: str, body: bytes, headers: Headers) -> None:
        self.method = method
        self.url = _URL(path)
        self.headers = headers
        self._body = body

    async def body(self) -> bytes:
        return self._body

    async def stream(self):
        yield self._body


class _Tx:
    def __init__(self, conn: Conn) -> None:
        self.conn = conn

    async def __aenter__(self) -> Conn:
        self.conn.in_tx = True
        return self.conn

    async def __aexit__(self, *exc: object) -> bool:
        self.conn.in_tx = False
        return False


class _CM:
    def __init__(self, conn: Conn) -> None:
        self.conn = conn

    async def __aenter__(self) -> Conn:
        return self.conn

    async def __aexit__(self, *exc: object) -> bool:
        return False


class Conn:
    def __init__(self) -> None:
        self.in_tx = False
        self.status = "QUEUED"
        self.run_id = uuid4()
        self.queued = False

    def transaction(self) -> _Tx:
        return _Tx(self)

    async def fetchval(self, sql: str, *args: object):
        if "INSERT INTO analysis_runs" in sql:
            return self.run_id
        if "run_status='RUNNING'" in sql and "QUEUED" in sql:
            if self.status != "QUEUED":
                return None
            self.status = "RUNNING"
            return args[0]
        if "SELECT run_status" in sql:
            return self.status
        return 1

    async def fetchrow(self, sql: str, *args: object):
        return None

    async def execute(self, sql: str, *args: object) -> None:
        if "SET run_status='QUEUED'" in sql:
            self.queued = True
            self.status = "QUEUED"

    async def fetch(self, sql: str, *args: object):
        if "run_status='QUEUED'" in sql and self.status == "QUEUED":
            return [{"run_id": self.run_id}]
        return []


class Pool:
    def __init__(self, conn: Conn) -> None:
        self.conn = conn

    def acquire(self) -> _CM:
        return _CM(self.conn)

    async def close(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(main, "HMAC_SECRET", b"k" * 32)
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "off")
    S.registry = None
    S.pending = {}
    S.tasks = set()
    S.watcher = None
    S.pool = None
    S.inflight = set()
    yield
    S.registry = None
    S.pending = {}
    S.tasks = set()
    S.inflight = set()


def _payload() -> dict:
    return {
        "trigger": {"event_type": "PUSH"},
        "repository": {"scm_provider": "GITEA", "repository_id": "1", "owner": "example-owner",
                       "name": "qa-dummy", "visibility": "PRIVATE"},
        "revision": {"head_sha": "ab" * 20, "source_ref": "refs/heads/main", "changed_files": ["a.py"]},
        "initiator": {"username": "dev01", "actor_type": "HUMAN"},
        "execution": {"ci_provider": "GITEA_HOOK", "pipeline_id": "pre-receive", "ci_run_id": "run1",
                      "runner_type": "SELF_HOSTED"},
        "gate": {"gate_stage": "PRE_MERGE"},
        "authentication": {"auth_provider": "GITEA", "auth_method": "NONE"},
        "requested_at": "2026-12-29T00:00:00+00:00",
        "tracking": {"idempotency_key": "test:bundle-main"},
        "github_native_security": {"enabled": False},
    }


def _signed(monkeypatch: pytest.MonkeyPatch, method: str, path: str, body: bytes, content_type: str) -> FakeRequest:
    monkeypatch.setattr(main.time, "time", lambda: 1893456000)
    ts = "1893456000"
    sig = main.sign(main.HMAC_SECRET, ts, method, path, body)
    return FakeRequest(method, path, body, Headers({
        "Content-Type": content_type,
        "X-CodeGate-Timestamp": ts,
        "X-CodeGate-Signature": sig,
        "Content-Length": str(len(body)),
    }))


def _install_pool() -> Conn:
    conn = Conn()
    S.pool = Pool(conn)
    return conn


def _patch_scan(monkeypatch: pytest.MonkeyPatch, started: list) -> None:
    async def insert(conn, req):
        return uuid4()

    def no_block(req, run_id, admins):
        return []

    async def fake_process(req, run_id, workspace=None):
        started.append(workspace)

    monkeypatch.setattr(main, "insert_request", insert)
    monkeypatch.setattr(main, "prescan", no_block)
    monkeypatch.setattr(main, "process_run", fake_process)


@_sync
async def test_off_mode_response_matches_v02(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list = []
    _patch_scan(monkeypatch, started)
    _install_pool()
    body = json.dumps(_payload()).encode()
    res = await scan(_signed(monkeypatch, "POST", "/api/v1/code-gate/scan", body, "application/json"))
    assert res.status_code == 202
    payload = json.loads(res.body)
    assert set(payload) == {"run_id", "status"}
    assert payload["status"] == "QUEUED"
    await asyncio.sleep(0)
    assert started == [None]


@_sync
async def test_required_scan_waits_for_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    started: list = []
    _patch_scan(monkeypatch, started)
    conn = _install_pool()
    body = json.dumps(_payload()).encode()
    res = await scan(_signed(monkeypatch, "POST", "/api/v1/code-gate/scan", body, "application/json"))
    payload = json.loads(res.body)
    run_id = payload["run_id"]
    assert res.status_code == 202
    assert payload["status"] == "QUEUED"
    assert payload["bundle_required"] is True
    assert payload["bundle_upload"] == f"/api/v1/code-gate/runs/{run_id}/bundle"
    assert conn.queued is True
    assert run_id in {str(key) for key in S.pending}
    await asyncio.sleep(0)
    assert started == []


@_sync
async def test_put_413_and_401_leave_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    monkeypatch.setenv("GATE_BUNDLE_MAX_BYTES", "8")
    called = {"n": 0}

    async def boom(*args, **kwargs):
        called["n"] += 1
        raise AssertionError("db touched")

    S.registry = BundleWaitRegistry(
        get_status=boom, claim_running=boom, finalize_if_queued=boom, wait_seconds=60,
    )
    run_id = uuid4()
    path = f"/api/v1/code-gate/runs/{run_id}/bundle"
    with pytest.raises(main.HTTPException) as big:
        await put_bundle(run_id, FakeRequest("PUT", path, b"0123456789", Headers({"Content-Length": "10"})))
    assert big.value.status_code == 413
    assert called["n"] == 0
    with pytest.raises(main.HTTPException) as bad:
        await put_bundle(run_id, FakeRequest("PUT", path, b"tiny", Headers({
            "Content-Length": "4", "X-CodeGate-Timestamp": "1", "X-CodeGate-Signature": "00",
        })))
    assert bad.value.status_code == 401
    assert called["n"] == 0


@_sync
async def test_bad_bundle_finalizes_inside_transaction(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
    notes: list = []

    async def spy(conn, run_id, *, error_code, run_status, core_version="0.3"):
        assert conn.in_tx is True
        notes.append((error_code, run_status, core_version))
        if conn.status != "QUEUED":
            return False
        conn.status = run_status
        return True

    def reject(*args, **kwargs):
        raise BundleError("BUNDLE_BAD_ENTRY")

    monkeypatch.setattr(main, "finalize_queued_run", spy)
    monkeypatch.setattr(main, "accept_bundle", reject)
    conn = _install_pool()
    run_id = conn.run_id
    S.pending[run_id] = type("Req", (), {"revision": type("Rev", (), {"head_sha": "ab" * 20, "changed_files": ["a.py"]})()})()
    path = f"/api/v1/code-gate/runs/{run_id}/bundle"
    body = b"not-gzip"
    with pytest.raises(main.HTTPException) as err:
        await put_bundle(run_id, _signed(monkeypatch, "PUT", path, body, "application/gzip"))
    assert err.value.status_code == 400
    assert err.value.detail == "BUNDLE_BAD_ENTRY"
    assert notes == [("BUNDLE_BAD_ENTRY", "FAILED", main.CORE_VERSION)]
    assert run_id not in S.pending
    assert not (tmp_path / str(run_id)).exists()


@_sync
async def test_put_starts_process_with_workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
    started: list = []

    async def fake_process(req, run_id, workspace=None):
        started.append(workspace)

    def accept(body, dest, head_sha, changed, header, limits):
        assert header == "ab" * 32
        (dest / "a.py").write_bytes(b"x")
        return "cd" * 32

    monkeypatch.setattr(main, "process_run", fake_process)
    monkeypatch.setattr(main, "accept_bundle", accept)
    conn = _install_pool()
    run_id = conn.run_id
    S.pending[run_id] = type("Req", (), {"revision": type("Rev", (), {"head_sha": "ab" * 20, "changed_files": ["a.py"]})()})()
    path = f"/api/v1/code-gate/runs/{run_id}/bundle"
    req = _signed(monkeypatch, "PUT", path, b"gzip-bytes", "application/gzip")
    req.headers["X-CodeGate-Bundle-SHA256"] = "ab" * 32
    res = await put_bundle(run_id, req)
    assert res.status_code == 202
    body = json.loads(res.body)
    assert body["bundle_sha256"] == "cd" * 32
    assert body["status"] == "RUNNING"
    assert conn.status == "RUNNING"
    await asyncio.sleep(0)
    assert started and started[0] == tmp_path / str(run_id)


def _pending(run_id):
    revision = type("Rev", (), {"head_sha": "ab" * 20, "changed_files": ["a.py"]})()
    return type("Req", (), {"revision": revision})()


@_sync
async def test_overlapping_puts_second_is_409(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """같은 run 에 PUT 이 겹치면 뒤의 요청은 409 이고, run 을 마감하지 않는다."""
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
    notes: list = []
    entered = threading.Event()
    release = threading.Event()
    calls = {"n": 0}

    async def spy(conn, run_id, *, error_code, run_status, core_version="0.3"):
        notes.append((error_code, run_status))
        return False

    def accept(body, dest, head_sha, changed, header, limits):
        calls["n"] += 1
        if calls["n"] == 1:
            entered.set()
            release.wait(2)
        (dest / "a.py").write_bytes(b"x")
        return "cd" * 32

    async def fake_process(req, run_id, workspace=None):
        return None

    monkeypatch.setattr(main, "finalize_queued_run", spy)
    monkeypatch.setattr(main, "accept_bundle", accept)
    monkeypatch.setattr(main, "process_run", fake_process)
    conn = _install_pool()
    run_id = conn.run_id
    S.pending[run_id] = _pending(run_id)
    path = f"/api/v1/code-gate/runs/{run_id}/bundle"

    def signed():
        req = _signed(monkeypatch, "PUT", path, b"gzip-bytes", "application/gzip")
        req.headers["X-CodeGate-Bundle-SHA256"] = "ab" * 32
        return req

    first = asyncio.create_task(put_bundle(run_id, signed()))
    assert await asyncio.to_thread(entered.wait, 2)
    with pytest.raises(main.HTTPException) as err:
        await put_bundle(run_id, signed())
    assert err.value.status_code == 409
    release.set()
    res = await first
    assert res.status_code == 202
    assert json.loads(res.body)["status"] == "RUNNING"
    assert calls["n"] == 1
    assert notes == []
    assert conn.status == "RUNNING"


@_sync
async def test_timeout_and_restart_use_transaction(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
    notes: list = []

    async def spy(conn, run_id, *, error_code, run_status, core_version="0.3"):
        assert conn.in_tx is True
        notes.append((error_code, run_status))
        if conn.status != "QUEUED":
            return False
        conn.status = run_status
        return True

    monkeypatch.setattr(main, "finalize_queued_run", spy)
    conn = _install_pool()
    clock = {"t": 0.0}
    S.registry = BundleWaitRegistry(
        get_status=main._db_status, claim_running=main._db_claim, finalize_if_queued=main._db_finalize,
        wait_seconds=60, clock=lambda: clock["t"],
    )
    S.registry.register(conn.run_id)
    S.pending[conn.run_id] = object()
    (tmp_path / str(conn.run_id)).mkdir()
    clock["t"] = 60
    await expire_waiting_bundles()
    assert notes == [("BUNDLE_TIMEOUT", "TIMEOUT")]
    assert conn.run_id not in S.pending
    assert not (tmp_path / str(conn.run_id)).exists()

    conn.status = "QUEUED"
    notes.clear()
    (tmp_path / str(conn.run_id)).mkdir()
    (tmp_path / "keep.txt").write_text("stay")
    await main._fail_queued_after_restart()
    assert notes == [("BUNDLE_TIMEOUT", "TIMEOUT")]
    assert not (tmp_path / str(conn.run_id)).exists()


@_sync
async def test_startup_required_purges_and_off_does_not(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(root))
    monkeypatch.setattr(main, "load_plugin", lambda spec, protocol: object())

    async def fake_pool(*args, **kwargs):
        return Pool(Conn())

    monkeypatch.setattr(main.asyncpg, "create_pool", fake_pool)
    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "off")
    kept = root / str(uuid4())
    kept.mkdir()
    async with main.lifespan(None):
        assert kept.is_dir()
        assert S.watcher is None

    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "sometimes")
    with pytest.raises(RuntimeError):
        async with main.lifespan(None):
            pass

    monkeypatch.setenv("COMMISSAR_BUNDLE_MODE", "required")
    stale = root / str(uuid4())
    stale.mkdir()
    (root / "keep.txt").write_text("stay")
    async with main.lifespan(None):
        assert not stale.exists()
        assert (root / "keep.txt").is_file()
        assert S.watcher is not None


@_sync
async def test_process_run_finally_removes_workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("COMMISSAR_WORKSPACE_ROOT", str(tmp_path))
    run_id = uuid4()
    dest = tmp_path / str(run_id)
    dest.mkdir()
    (dest / "a.py").write_text("x")

    class Boom:
        async def analyze(self, *args, **kwargs):
            raise RuntimeError("boom")

    S.static = Boom()
    S.pool = Pool(Conn())
    req = type("Req", (), {})()
    await main.process_run(req, run_id, dest)
    assert not dest.exists()

# END OF test_main_bundle.py
