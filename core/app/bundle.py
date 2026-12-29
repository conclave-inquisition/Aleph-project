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
    return os.O_CREAT | os.O_EXCL | extra | os.O_WRONLY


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
