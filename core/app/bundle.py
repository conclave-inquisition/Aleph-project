"""검사 대상 코드 묶음 검증·풀기·대기 상태 전환.

묶음은 신뢰하지 않는 입력이다. 풀기만 하고 실행하지 않는다.
실패 예외의 문자열은 코드만 담는다(경로·내용 반사 금지).

재시작 마감은 CodeGateRequest 를 다시 만들지 않는다.
code_gate_requests 에 authentication 컬럼이 없고 auth_method 는 필수라
요청 객체를 복원하면 값을 지어 내게 된다. finalize 가 쓰는 필드는
요청 행의 컬럼으로 충분하다.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import shutil
import stat
import tarfile
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from contracts.models_v1_2_3 import Decision, RequiredCheckStatus, Severity

MANIFEST_NAME = ".commissar-bundle.json"
BUNDLE_VERSION = "1"

_CHECK = {
    Decision.PASS: RequiredCheckStatus.SUCCESS,
    Decision.REVIEW: RequiredCheckStatus.PENDING,
    Decision.BLOCK: RequiredCheckStatus.FAILURE,
    Decision.ERROR: RequiredCheckStatus.FAILURE,
}
_SEVERITY = {
    Decision.PASS: Severity.INFO,
    Decision.REVIEW: Severity.MEDIUM,
    Decision.ERROR: Severity.HIGH,
    Decision.BLOCK: Severity.CRITICAL,
}


class BundleError(Exception):
    """실패 사유는 code 뿐이다. args 에도 경로를 넣지 않는다."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class BundleLimits:
    max_compressed: int = 5 * 1024 * 1024
    max_unpacked: int = 20 * 1024 * 1024
    max_files: int = 500
    max_file_bytes: int = 1 * 1024 * 1024
    max_path_bytes: int = 400
    wait_seconds: int = 60


def _positive_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} 값이 올바르지 않습니다") from None
    if value <= 0:
        raise RuntimeError(f"{name} 값이 올바르지 않습니다")
    return value


def bundle_mode() -> str:
    """비어 있거나 없으면 off. off 와 required 외에는 시작을 막는다."""
    raw = os.environ.get("COMMISSAR_BUNDLE_MODE", "")
    if raw == "" or raw == "off":
        return "off"
    if raw == "required":
        return "required"
    raise RuntimeError("COMMISSAR_BUNDLE_MODE 는 off 또는 required 만 허용됩니다")


def bundle_limits() -> BundleLimits:
    base = BundleLimits()
    return BundleLimits(
        max_compressed=_positive_env("GATE_BUNDLE_MAX_BYTES", base.max_compressed),
        max_unpacked=_positive_env("GATE_BUNDLE_MAX_UNPACKED_BYTES", base.max_unpacked),
        max_files=_positive_env("GATE_BUNDLE_MAX_FILES", base.max_files),
        max_file_bytes=_positive_env("GATE_BUNDLE_MAX_FILE_BYTES", base.max_file_bytes),
        max_path_bytes=_positive_env("GATE_BUNDLE_MAX_PATH_BYTES", base.max_path_bytes),
        wait_seconds=_positive_env("GATE_BUNDLE_WAIT_SECONDS", base.wait_seconds),
    )


def workspace_root() -> Path:
    raw = os.environ.get("COMMISSAR_WORKSPACE_ROOT", "")
    return Path(raw) if raw else Path("/var/lib/commissar/ws")


def _same_hex(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def _as_bundle_error(exc: BaseException) -> BundleError | None:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, BundleError):
            return cur
        cur = cur.__cause__ or cur.__context__
    return None


def _check_rel_path(path: object, limits: BundleLimits) -> str:
    if not isinstance(path, str) or path == "":
        raise BundleError("BUNDLE_BAD_ENTRY")
    try:
        encoded = path.encode("utf-8")
    except UnicodeError:
        raise BundleError("BUNDLE_BAD_ENTRY") from None
    if len(encoded) > limits.max_path_bytes:
        raise BundleError("BUNDLE_TOO_LARGE")
    if "\\" in path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise BundleError("BUNDLE_BAD_ENTRY")
    if path.startswith(("/", "./", "../")):
        raise BundleError("BUNDLE_BAD_ENTRY")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BundleError("BUNDLE_BAD_ENTRY")
    if parts[0] == ".git":
        raise BundleError("BUNDLE_BAD_ENTRY")
    return path


def _object_dict(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    return cast(dict[str, object], value)


def _object_list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    return cast(list[object], value)


class _LimitedReader:
    """gzip 해제 스트림이 상한을 넘으면 더 읽지 않는다."""

    def __init__(self, raw: gzip.GzipFile, limit: int) -> None:
        self._raw = raw
        self._limit = limit
        self._n = 0
        self.mode = getattr(raw, "mode", "rb")

    def read(self, size: int = -1, /) -> bytes:
        if size < 0:
            size = 1024 * 1024
        data = self._raw.read(size)
        if not data:
            return b""
        self._n += len(data)
        if self._n > self._limit:
            raise BundleError("BUNDLE_TOO_LARGE")
        return data

    def write(self, data: bytes, /) -> object:
        raise BundleError("BUNDLE_BAD_ARCHIVE")

    def tell(self) -> int:
        return self._n

    def seek(self, pos: int, /) -> object:
        raise BundleError("BUNDLE_BAD_ARCHIVE")

    def close(self) -> None:
        self._raw.close()


def _read_exact(
    tf: tarfile.TarFile, member: tarfile.TarInfo, limits: BundleLimits
) -> bytes:
    if member.size < 0:
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    if member.size > limits.max_file_bytes:
        raise BundleError("BUNDLE_TOO_LARGE")
    src = tf.extractfile(member)
    if src is None:
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    chunks: list[bytes] = []
    got = 0
    while got < member.size:
        chunk = src.read(min(65536, member.size - got))
        if not chunk:
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        got += len(chunk)
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_manifest(
    data: bytes,
    limits: BundleLimits,
    head_sha: str,
    changed_files: Iterable[str],
) -> dict[str, tuple[str, int]]:
    try:
        loaded = json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise BundleError("BUNDLE_BAD_ARCHIVE") from None
    obj = _object_dict(loaded)
    if set(obj) != {"bundle_version", "head_sha", "files", "deleted"}:
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    head = obj.get("head_sha")
    if obj.get("bundle_version") != BUNDLE_VERSION or not isinstance(head, str):
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    if head != head_sha:
        raise BundleError("BUNDLE_MANIFEST_MISMATCH")
    files = _object_list(obj.get("files"))
    deleted = _object_list(obj.get("deleted"))
    if len(files) + len(deleted) > limits.max_files:
        raise BundleError("BUNDLE_TOO_LARGE")
    expected: dict[str, tuple[str, int]] = {}
    paths: list[str] = []
    for item in files:
        entry = _object_dict(item)
        if set(entry) != {"path", "sha256", "size"}:
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        path = _check_rel_path(entry.get("path"), limits)
        digest = entry.get("sha256")
        size = entry.get("size")
        if path == MANIFEST_NAME:
            raise BundleError("BUNDLE_BAD_ENTRY")
        if not isinstance(digest, str):
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        if size > limits.max_file_bytes:
            raise BundleError("BUNDLE_TOO_LARGE")
        if path in expected:
            raise BundleError("BUNDLE_BAD_ENTRY")
        expected[path] = (digest, size)
        paths.append(path)
    for item in deleted:
        if not isinstance(item, str):
            raise BundleError("BUNDLE_BAD_ARCHIVE")
        path = _check_rel_path(item, limits)
        if path == MANIFEST_NAME or path in expected:
            raise BundleError("BUNDLE_BAD_ENTRY")
        paths.append(path)
    if len(paths) != len(set(paths)) or set(paths) != set(changed_files):
        raise BundleError("BUNDLE_MANIFEST_MISMATCH")
    return expected


def _reject_special(member: tarfile.TarInfo) -> None:
    if (
        member.issym()
        or member.islnk()
        or member.ischr()
        or member.isblk()
        or member.isfifo()
    ):
        raise BundleError("BUNDLE_BAD_ENTRY")
    if not member.isreg():
        raise BundleError("BUNDLE_BAD_ENTRY")


def _mkdirs(dest: Path, rel: str) -> Path:
    cur = dest
    parts = rel.split("/")
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise BundleError("BUNDLE_BAD_ENTRY")
        try:
            os.mkdir(cur, 0o700)
        except FileExistsError:
            info = os.lstat(cur)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise BundleError("BUNDLE_BAD_ENTRY")
        except OSError:
            raise BundleError("WORKSPACE_ERROR") from None
    return cur / parts[-1]


def _open_flags() -> int:
    """O_NOFOLLOW 는 리눅스에만 있다. 타입 검사(윈도우)에서는 0, 실행은 리눅스 값이다."""
    extra = getattr(os, "O_NOFOLLOW", 0)
    if not isinstance(extra, int):
        extra = 0
    return os.O_CREAT | os.O_EXCL | extra | os.O_WRONLY | getattr(os, "O_BINARY", 0)


def _write_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    target: Path,
    digest: str,
    size: int,
    limits: BundleLimits,
    unpacked: int,
) -> int:
    if member.size != size:
        raise BundleError("BUNDLE_HASH_MISMATCH")
    if size > limits.max_file_bytes or unpacked + size > limits.max_unpacked:
        raise BundleError("BUNDLE_TOO_LARGE")

    src = tf.extractfile(member)
    if src is None:
        raise BundleError("BUNDLE_BAD_ARCHIVE")

    fd: int | None = None
    try:
        try:
            fd = os.open(str(target), _open_flags(), 0o600)
        except FileExistsError:
            raise BundleError("BUNDLE_BAD_ENTRY") from None
        except OSError:
            raise BundleError("WORKSPACE_ERROR") from None

        h = hashlib.sha256()
        got = 0
        while got < size:
            chunk = src.read(min(65536, size - got))
            if not chunk:
                raise BundleError("BUNDLE_BAD_ARCHIVE")
            got += len(chunk)
            h.update(chunk)

            view = memoryview(chunk)
            while view:
                try:
                    written = os.write(fd, view)
                except OSError:
                    raise BundleError("WORKSPACE_ERROR") from None
                if written <= 0:
                    raise BundleError("WORKSPACE_ERROR")
                view = view[written:]

        if src.read(1):
            raise BundleError("BUNDLE_TOO_LARGE")
        if not _same_hex(h.hexdigest(), digest):
            raise BundleError("BUNDLE_HASH_MISMATCH")
        return unpacked + size
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = None
        try:
            target.unlink()
        except (FileNotFoundError, OSError):
            pass
        raise
    finally:
        src.close()
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _walk(
    tf: tarfile.TarFile,
    dest: Path,
    limits: BundleLimits,
    head_sha: str,
    changed_files: Iterable[str],
) -> None:
    expected: dict[str, tuple[str, int]] | None = None
    unpacked = 0
    seen: set[str] = set()
    while True:
        member = tf.next()
        if member is None:
            break
        if member.isdir():
            continue
        if expected is None:
            if member.name != MANIFEST_NAME or not member.isreg():
                raise BundleError("BUNDLE_BAD_ARCHIVE")
            data = _read_exact(tf, member, limits)
            unpacked += len(data)
            if unpacked > limits.max_unpacked:
                raise BundleError("BUNDLE_TOO_LARGE")
            expected = _parse_manifest(data, limits, head_sha, changed_files)
            continue
        _reject_special(member)
        _check_rel_path(member.name, limits)
        if member.name == MANIFEST_NAME or member.name in seen:
            raise BundleError("BUNDLE_BAD_ENTRY")
        if member.name not in expected:
            raise BundleError("BUNDLE_MANIFEST_MISMATCH")
        seen.add(member.name)
        digest, size = expected[member.name]
        target = _mkdirs(dest, member.name)
        unpacked = _write_member(tf, member, target, digest, size, limits, unpacked)
    if expected is None or set(seen) != set(expected):
        raise BundleError(
            "BUNDLE_BAD_ARCHIVE" if expected is None else "BUNDLE_MANIFEST_MISMATCH"
        )


def _wipe(dest: Path) -> None:
    """dest 루트는 유지하고 추출된 내용을 모두 제거한다."""
    _relax(dest)
    for child in dest.iterdir():
        if child.is_symlink() or not child.is_dir():
            child.unlink()
        else:
            shutil.rmtree(child)


def _chmod_tree(dest: Path) -> None:
    """풀린 파일은 0o400, 디렉터리는 0o500. 안쪽부터 바꾼다."""
    for root, dirs, files in os.walk(dest, topdown=False, followlinks=False):
        root_path = Path(root)
        for name in files:
            os.chmod(root_path / name, 0o400)
        for name in dirs:
            os.chmod(root_path / name, 0o500)
    os.chmod(dest, 0o500)


def accept_bundle(
    body: object,
    dest: Path,
    head_sha: str,
    changed_files: Iterable[str],
    header_sha256: str | None,
    limits: BundleLimits,
) -> str:
    """검증 후 dest 에 소스를 푼다. 매니페스트는 dest 에 쓰지 않는다. 반환은 압축본 sha256."""
    if not isinstance(body, (bytes, bytearray)):
        raise BundleError("BUNDLE_BAD_ARCHIVE")
    raw = bytes(body)
    if len(raw) > limits.max_compressed:
        raise BundleError("BUNDLE_TOO_LARGE")
    digest = hashlib.sha256(raw).hexdigest()
    if header_sha256 is not None and not _same_hex(
        digest, header_sha256.strip().lower()
    ):
        raise BundleError("BUNDLE_HASH_MISMATCH")
    if not dest.is_dir() or dest.is_symlink():
        raise BundleError("WORKSPACE_ERROR")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            reader = _LimitedReader(gz, limits.max_unpacked)
            with tarfile.open(fileobj=reader, mode="r|") as tf:
                _walk(tf, dest, limits, head_sha, changed_files)
        _chmod_tree(dest)
    except Exception as exc:  # noqa: BLE001  실패 내용은 코드만 남긴다
        _wipe(dest)
        found = _as_bundle_error(exc)
        if found is not None:
            raise BundleError(found.code) from None
        raise BundleError("BUNDLE_BAD_ARCHIVE") from None
    return digest


def _relax(path: Path) -> None:
    if path.is_symlink():
        return
    if not path.exists():
        return
    if path.is_dir():
        try:
            os.chmod(path, 0o700)
        except OSError:
            return
        for child in list(path.iterdir()):
            _relax(child)
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            return


def run_dir_path(root: Path, run_id: object) -> Path | None:
    """root 바로 아래 run 폴더 경로. run_id 는 UUID 형식만 받는다.

    run_id 는 URL 에서 온 값이라 경로를 만들 때 두 번 확인한다.
    1) UUID 로 다시 만들어 글자 종류를 고정(16진수와 '-' 만)
    2) 정규화한 경로가 root 안쪽인지 접두사로 확인 (경로 조작 방어, CodeQL py/path-injection 권장 형태)
    """
    try:
        name = str(UUID(str(run_id)))
    except (ValueError, TypeError, AttributeError):
        return None
    base = os.path.realpath(root)
    full = os.path.normpath(os.path.join(base, name))
    if not full.startswith(base + os.sep) or os.path.dirname(full) != base:
        return None
    return Path(full)


def remove_run_dir(root: Path, run_id: UUID) -> None:
    """root 의 직접 자식만 지운다. 심볼릭 링크는 따라가지 않고 링크만 제거한다."""
    if not root.is_dir() or root.is_symlink():
        return
    target = run_dir_path(root, run_id)
    if target is None:
        return
    if target.is_symlink():
        target.unlink()
        return
    if not target.is_dir():
        return
    _relax(target)
    shutil.rmtree(target)


def purge_workspace_root(root: Path) -> int:
    """시작 시 잔여 run 디렉터리만 지운다. UUID 이름이 아닌 항목은 남긴다."""
    if not root.is_dir() or root.is_symlink():
        return 0
    removed = 0
    for child in list(root.iterdir()):
        if child.is_symlink():
            child.unlink()
            removed += 1
            continue
        if not child.is_dir():
            continue
        try:
            UUID(child.name)
        except ValueError:
            continue
        remove_run_dir(root, UUID(child.name))
        removed += 1
    return removed


def _dumps(value: Any) -> str:
    return json.dumps(value, default=str, ensure_ascii=False)


async def claim_bundle_run(conn: Any, run_id: UUID) -> bool:
    """QUEUED 인 run 만 RUNNING 으로 바꾼다. 진 쪽은 None 이라 False."""
    found = await conn.fetchval(
        "UPDATE analysis_runs SET run_status='RUNNING' "
        "WHERE run_id=$1 AND run_status='QUEUED' RETURNING run_id",
        run_id,
    )
    return found is not None


async def finalize_queued_run(
    conn: Any,
    run_id: UUID,
    *,
    error_code: str,
    run_status: str,
    stage: str = "bundle",
    core_version: str = "0.3",
) -> bool:
    """QUEUED 일 때만 ERROR 판정·감사·Outbox 를 남긴다.

    요청 행이 없어도 인증 값을 만들지 않는다. 없는 컬럼은 기록에 빈 값으로 둔다.
    """
    updated = await conn.fetchrow(
        "UPDATE analysis_runs SET run_status=$2, total_finding_count=0, error_code=$3, completed_at=NOW() "
        "WHERE run_id=$1 AND run_status='QUEUED' RETURNING run_id, request_id, correlation_id",
        run_id,
        run_status,
        error_code,
    )
    if updated is None:
        return False
    req = await conn.fetchrow(
        "SELECT request_id, correlation_id, repository_full_name, head_sha, source_ref, "
        "scm_provider, ci_provider, gate_stage, policy_version, initiator_username "
        "FROM code_gate_requests WHERE request_id=$1",
        updated["request_id"],
    )
    decision = Decision.ERROR
    policy_version = (req["policy_version"] if req else None) or "1.2.3"
    repo = (req["repository_full_name"] if req else None) or ""
    head_sha = (req["head_sha"] if req else None) or ""
    source_ref = (req["source_ref"] if req else None) or ""
    username = req["initiator_username"] if req else None
    reasons = [error_code]
    decision_id = await conn.fetchval(
        "INSERT INTO policy_decisions (run_id, decision, policy_version, decision_reasons, "
        "blocking_finding_ids, required_check_status, error_code) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING decision_id",
        run_id,
        decision.value,
        policy_version,
        _dumps(reasons),
        _dumps([]),
        _CHECK[decision].value,
        error_code,
    )
    correlation_id = req["correlation_id"] if req else updated["correlation_id"]
    attrs = {
        "decision": decision.value,
        "decision_id": str(decision_id),
        "request_id": str(updated["request_id"]) if updated["request_id"] else "",
        "head_sha": head_sha,
        "source_ref": source_ref,
        "scm_provider": (req["scm_provider"] if req else None) or "",
        "ci_provider": (req["ci_provider"] if req else None) or "",
        "gate_stage": (req["gate_stage"] if req else None) or "",
        "stage": stage,
        "finding_count": 0,
        "reasons": error_code,
        "error_code": error_code,
        "core_version": core_version,
    }
    who = username or "unknown"
    message = f"[{decision.value}] {repo}@{head_sha[:8]} ({stage}) by {who}"
    audit_id = await conn.fetchval(
        "INSERT INTO audit_events (correlation_id, event_source, event_category, event_type, severity, "
        "repository_full_name, run_id, actor_id, message, attributes) "
        "VALUES ($1,'commissar-core','POLICY_DECISION',$2,$3,$4,$5,$6,$7,$8) RETURNING audit_event_id",
        correlation_id,
        f"codegate.decision.{decision.value.lower()}",
        _SEVERITY[decision].value,
        repo or None,
        run_id,
        username,
        message,
        _dumps(attrs),
    )
    dedupe_key = f"{repo}:{head_sha}:{decision.value}"
    for system, workflow in (("WAZUH", None), ("SHUFFLE", "WF-GLOBAL-ALERT")):
        await conn.execute(
            "INSERT INTO integration_deliveries (source_event_type, source_event_id, target_system, "
            "target_workflow, dedupe_key, payload_redaction_status) "
            "VALUES ('AUDIT_EVENT',$1,$2,$3,$4,'NOT_REQUIRED')",
            audit_id,
            system,
            workflow,
            dedupe_key,
        )
    return True


GetStatus = Callable[[UUID], Awaitable[str | None]]
ClaimRunning = Callable[[UUID], Awaitable[bool]]
FinalizeQueued = Callable[[UUID, str, str], Awaitable[bool]]


class BundleWaitRegistry:
    """대기 등록과 시간 초과. 상태 전환은 주입된 DB 함수가 QUEUED 일 때만 한다."""

    def __init__(
        self,
        *,
        get_status: GetStatus,
        claim_running: ClaimRunning,
        finalize_if_queued: FinalizeQueued,
        wait_seconds: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if clock is None:
            clock = time.monotonic
        self._get_status = get_status
        self._claim_running = claim_running
        self._finalize_if_queued = finalize_if_queued
        self._wait_seconds = wait_seconds
        self._clock = clock
        self._deadlines: dict[UUID, float] = {}

    def register(self, run_id: UUID) -> None:
        self._deadlines[run_id] = self._clock() + self._wait_seconds

    async def admit_put(
        self, run_id: UUID, *, body_too_large: bool, signature_ok: bool
    ) -> int | None:
        """서명 확인 전의 413·401 은 DB 를 건드리지 않는다. 통과면 None."""
        if body_too_large:
            return 413
        if not signature_ok:
            return 401
        status = await self._get_status(run_id)
        if status is None:
            return 404
        if status != "QUEUED":
            return 409
        return None

    async def reject_bundle(self, run_id: UUID, code: str) -> int:
        won = await self._finalize_if_queued(run_id, code, "FAILED")
        if won:
            self._deadlines.pop(run_id, None)
        return 400 if won else 409

    async def accept_for_scan(self, run_id: UUID) -> int:
        won = await self._claim_running(run_id)
        if won:
            self._deadlines.pop(run_id, None)
        return 202 if won else 409

    async def expire_due(self) -> list[UUID]:
        now = self._clock()
        due = [
            run_id
            for run_id, deadline in list(self._deadlines.items())
            if now >= deadline
        ]
        ended: list[UUID] = []
        for run_id in due:
            self._deadlines.pop(run_id, None)
            if await self._finalize_if_queued(run_id, "BUNDLE_TIMEOUT", "TIMEOUT"):
                ended.append(run_id)
        return ended

    async def close_restart(self, run_ids: Iterable[UUID]) -> list[UUID]:
        """재시작 시 DB 가 알려 준 QUEUED run 만 마감 시도한다. 진 쪽은 건너뛴다."""
        ended: list[UUID] = []
        for run_id in run_ids:
            self._deadlines.pop(run_id, None)
            if await self._finalize_if_queued(run_id, "BUNDLE_TIMEOUT", "TIMEOUT"):
                ended.append(run_id)
        return ended


# END OF bundle.py
