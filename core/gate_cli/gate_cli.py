#!/usr/bin/env python3
"""
커밋사르 gate_cli (PART 3A) - Gitea pre-receive 훅에서 실행.
표준 입력: "<old-sha> <new-sha> <ref>" 줄들 (git pre-receive 규약)
동작: 새로 들어오는 커밋의 바뀐 파일 목록을 모아 Core /api/v1/code-gate/scan 에 HMAC 서명 요청
      → 202면 runs/{id} 폴링 → 판정에 따라 종료 코드 (0 = 푸시 허용, 1 = 거부)
      scan 응답에 bundle_required 가 없으면 위와 같다(서버 off).
      bundle_required 이면 head 기준 tar.gz 를 bundle_upload 로 PUT 한 뒤 같은 폴링을 한다.
원칙: Fail-Closed. Core에 닿지 못하거나 시간 초과·형식 오류면 거부한다.
설정: /etc/commissar/gate.env (root:git 640)
  GATE_HMAC_SECRET=...           (필수)
  GATE_API_URL=http://<core-host>:8088
  GATE_TIMEOUT_SECONDS=90        (선택)
  GATE_REVIEW_BLOCK_REFS=refs/heads/main,refs/heads/master   (REVIEW 판정을 거부로 처리할 브랜치)
  GATE_REPO_VISIBILITY=PRIVATE   (선택)
  GATE_BUNDLE_MAX_BYTES=5242880  (선택, 압축 묶음 상한)
  GATE_BUNDLE_MAX_UNPACKED_BYTES / GATE_BUNDLE_MAX_FILES / GATE_BUNDLE_MAX_FILE_BYTES / GATE_BUNDLE_MAX_PATH_BYTES
"""
import gzip, hashlib, hmac, io, json, os, re, subprocess, sys, tarfile, tempfile, time
import urllib.request, urllib.error
from datetime import datetime, timezone

VERSION = "gate_cli 0.1"
ZERO = "0" * 40
MAX_FILES = 500
MAX_COMMITS = 200
BUNDLE_MAX_BYTES = 5 * 1024 * 1024
BUNDLE_MAX_UNPACKED = 20 * 1024 * 1024
BUNDLE_MAX_FILE = 1 * 1024 * 1024
BUNDLE_MAX_PATH = 400
MANIFEST_NAME = ".commissar-bundle.json"
_ERROR_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


def say(msg):
    sys.stderr.write(f"[커밋사르] {msg}\n")
    sys.stderr.flush()


def deny(msg):
    say(msg)
    say("푸시가 거부되었습니다.")
    sys.exit(1)


class BundleRefuse(Exception):
    """사람이 읽을 거부 이유. 파일 내용·경로는 넣지 않는다."""


def load_env(path):
    conf = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                conf[k.strip()] = v.strip().strip('"').strip("'")
    except OSError as e:
        deny(f"설정 파일을 읽을 수 없습니다 ({path}): {e.strerror}")
    return conf


def git(*args):
    # git 출력은 UTF-8 이다. 시스템 로캘(Windows cp949, 훅 환경의 C 로캘)로 읽으면 한글 경로에서 깨진다.
    r = subprocess.run(["git", *args], capture_output=True, encoding="utf-8",
                       errors="surrogateescape", check=False)
    if r.returncode != 0:
        deny(f"git 명령 실패: git {' '.join(args[:2])} …")
    return r.stdout


def new_commits(old, new, protected):
    """검사할 커밋 목록.
    보호 브랜치: 이 브랜치에 새로 들어오는 커밋 전부(old..new). 작업 브랜치에서 이미 REVIEW 받은 커밋을
                fast-forward로 main에 올려도 다시 검사된다.
    그 외: 저장소에 처음 들어오는 커밋만(어느 ref에서도 닿지 않는 것)."""
    if protected:
        rng = [new] if old == ZERO else [f"{old}..{new}"]
        out = git("rev-list", "--reverse", *rng)
    else:
        out = git("rev-list", "--reverse", new, "--not", "--all")
    return [c for c in out.split() if c]


def commit_files(c):
    # -z: 한글·공백·특수문자 경로를 git 이 따옴표로 감싸지 않게 한다.
    #     감싼 경로로는 head 에서 파일을 찾지 못해 "삭제"로 잘못 분류되고 검사에서 빠진다.
    out = git("diff-tree", "-z", "--no-commit-id", "--name-only", "-r", "-m", "--root", c)
    return [p for p in out.split("\0") if p]


def commit_meta(c):
    out = git("show", "-s", "--format=%an%x00%s", c)
    an, _, subj = out.rstrip("\n").partition("\x00")
    return an, subj


class Core:
    def __init__(self, url, secret):
        self.url, self.secret = url.rstrip("/"), secret.encode()

    def call(self, method, path, body=b"", content_type="application/json", extra=None):
        if not isinstance(body, bytes):
            body = body.encode()
        ts = str(int(time.time()))
        sig = hmac.new(self.secret, f"{ts}\n{method}\n{path}\n".encode() + body, hashlib.sha256).hexdigest()
        headers = {"Content-Type": content_type, "X-CodeGate-Timestamp": ts,
                   "X-CodeGate-Signature": sig, "User-Agent": VERSION}
        if extra:
            headers.update(extra)
        data = body if method in ("POST", "PUT") else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}
        except (urllib.error.URLError, OSError, ValueError) as e:
            deny(f"게이트 서버에 연결할 수 없습니다 (Fail-Closed): {getattr(e, 'reason', e)}")


def idem_key(env, repo_id, ref, new):
    """같은 푸시 안에서만 같은 키. 푸시를 다시 하면(관리자·재시도) 새 판정을 받는다.
    git이 푸시마다 만드는 격리 폴더 이름(objects/incoming-XXXX)을 푸시 식별자로 쓴다."""
    q = os.path.basename(env.get("GIT_QUARANTINE_PATH", "").rstrip("/")) or f"t{int(time.time())}"
    return f"gitea:{repo_id}:{ref}:{new}:{env.get('GITEA_PUSHER_NAME', '')}:{q}"


def build_request(env, old, new, ref, commits, files):
    repo_id = env.get("GITEA_REPO_ID", "0")
    summary = []
    for c in commits[-10:][::-1]:
        an, subj = commit_meta(c)
        summary.append({"sha": c[:12], "author": an, "message": subj[:200], "files": commit_files(c)[:20]})
    return {
        "schema_version": "1.2.3",
        "request_type": "INITIAL",
        "trigger": {"event_type": "PUSH"},
        "repository": {"scm_provider": "GITEA", "repository_id": repo_id,
                       "owner": env.get("GITEA_REPO_USER_NAME", "unknown"),
                       "name": env.get("GITEA_REPO_NAME", "unknown"),
                       "visibility": env.get("GATE_REPO_VISIBILITY", "PRIVATE")},
        "revision": {"head_sha": new, "base_sha": None if old == ZERO else old, "source_ref": ref,
                     "changed_files": files, "recent_commits_summary": summary},
        "initiator": {"platform_user_id": env.get("GITEA_PUSHER_ID"),
                      "username": env.get("GITEA_PUSHER_NAME"), "actor_type": "HUMAN"},
        "execution": {"ci_provider": "GITEA_HOOK", "pipeline_id": "pre-receive", "ci_run_id": new[:12],
                      "runner_type": "SELF_HOSTED", "timeout_seconds": int(env.get("GATE_TIMEOUT_SECONDS", "90"))},
        "gate": {"gate_stage": "PRE_MERGE"},
        "github_native_security": {"enabled": False},
        "authentication": {"auth_provider": "GITEA", "auth_method": "NONE"},
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "tracking": {"idempotency_key": idem_key(env, repo_id, ref, new)},
    }


def _git_raw(args):
    env = dict(os.environ, GIT_LITERAL_PATHSPECS="1")  # 경로의 * ? [ 를 패턴으로 해석하지 않는다
    if os.name == "nt":
        argv = ["git", *args]
    else:
        # 훅 환경이 C 로캘이어도 한글 경로를 그대로 넘기도록 UTF-8 바이트로 준다.
        argv = [b"git", *(a.encode("utf-8", "surrogateescape") if isinstance(a, str) else a for a in args)]
    return subprocess.run(argv, capture_output=True, check=False, env=env)


def _limit(env, name, default):
    raw = str(env.get(name, "") or "")
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise BundleRefuse(f"{name} 값이 올바르지 않습니다") from None
    if value <= 0:
        raise BundleRefuse(f"{name} 값이 올바르지 않습니다")
    return value


def _amount(n):
    if n % (1024 * 1024) == 0:
        return f"{n // (1024 * 1024)}MiB"
    if n % 1024 == 0:
        return f"{n // 1024}KiB"
    return f"{n}바이트"


def _mode(head, path):
    """head 에서의 파일 종류. head 에 없으면 None(삭제). 확인 자체가 실패하면 거부한다.
    읽기 실패를 "삭제"로 처리하면 그 파일이 검사에서 빠지므로(Fail-Open) 구분한다."""
    r = _git_raw(["ls-tree", "-z", head, "--", path])
    if r.returncode != 0:
        raise BundleRefuse("파일 종류를 확인하지 못했습니다 (Fail-Closed)")
    if not r.stdout:
        return None
    entry = r.stdout.split(b"\0", 1)[0]
    meta, _, name = entry.partition(b"\t")
    if name.decode("utf-8", "surrogateescape") != path:
        raise BundleRefuse("파일 종류를 확인하지 못했습니다 (Fail-Closed)")
    return meta.split(b" ", 1)[0].decode("ascii", "replace")


def _classify(head, path, max_file):
    mode = _mode(head, path)
    if mode is None:
        return "deleted", b""
    if mode == "160000":
        raise BundleRefuse("서브모듈은 묶음으로 보낼 수 없습니다. 서브모듈 변경을 빼고 다시 푸시하세요")
    if mode == "040000":
        raise BundleRefuse("디렉터리는 묶음으로 보낼 수 없습니다. 파일만 나눠 푸시하세요")
    if mode not in ("100644", "100755", "120000"):
        raise BundleRefuse("묶음으로 보낼 수 없는 파일 종류입니다 (Fail-Closed)")
    sized = _git_raw(["cat-file", "-s", f"{head}:{path}"])
    if sized.returncode != 0:
        raise BundleRefuse("파일 내용을 읽지 못했습니다 (Fail-Closed)")
    try:
        size = int(sized.stdout.strip() or b"")
    except ValueError:
        raise BundleRefuse("파일 내용을 읽지 못했습니다 (Fail-Closed)") from None
    if size > max_file:
        raise BundleRefuse(f"파일 하나가 {_amount(max_file)}를 넘습니다. 큰 파일을 빼고 나눠 푸시하세요")
    blob = _git_raw(["cat-file", "-p", f"{head}:{path}"])
    if blob.returncode != 0 or len(blob.stdout) != size:
        raise BundleRefuse("파일 내용을 읽지 못했습니다 (Fail-Closed)")
    return "file", blob.stdout
def _manifest(head, files, deleted):
    doc = {
        "bundle_version": "1",
        "head_sha": head,
        "files": [{"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)} for path, data in files],
        "deleted": [path for path in deleted],
    }
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _add_member(tf, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.type = tarfile.REGTYPE
    tf.addfile(info, io.BytesIO(data))


def _pack(manifest, files):
    """임시 파일에만 쓴다. 같은 커밋이면 mtime·gzip 시각을 고정해 같은 바이트가 된다."""
    tmp = tempfile.NamedTemporaryFile(prefix="commissar-bundle-", delete=False)  # noqa: SIM115
    name = tmp.name
    try:
        with gzip.GzipFile(filename="", mode="wb", fileobj=tmp, mtime=0, compresslevel=9) as gz, \
                tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf:
            _add_member(tf, MANIFEST_NAME, manifest)
            for path, data in files:
                _add_member(tf, path, data)
        tmp.flush()
        tmp.seek(0)
        return tmp.read()
    finally:
        tmp.close()
        try:
            os.unlink(name)
        except OSError:
            pass


def build_bundle(env, head, paths):
    """changed_files 를 head 기준 tar.gz 로 만든다. 상한을 넘기면 묶음을 반환하지 않는다.
    서브모듈이면 임시 파일을 만들기 전에 거부한다."""
    max_files = _limit(env, "GATE_BUNDLE_MAX_FILES", MAX_FILES)
    max_file = _limit(env, "GATE_BUNDLE_MAX_FILE_BYTES", BUNDLE_MAX_FILE)
    max_path = _limit(env, "GATE_BUNDLE_MAX_PATH_BYTES", BUNDLE_MAX_PATH)
    max_unpacked = _limit(env, "GATE_BUNDLE_MAX_UNPACKED_BYTES", BUNDLE_MAX_UNPACKED)
    max_compressed = _limit(env, "GATE_BUNDLE_MAX_BYTES", BUNDLE_MAX_BYTES)
    ordered = sorted(paths)
    if len(ordered) > max_files:
        raise BundleRefuse(f"바뀐 파일 {len(ordered)}개 (상한 {max_files}). 나눠서 푸시하세요")
    files, deleted = [], []
    unpacked = 0
    for path in ordered:
        try:
            path_len = len(path.encode("utf-8"))
        except UnicodeError:
            raise BundleRefuse("경로를 읽지 못했습니다 (Fail-Closed)") from None
        if path_len > max_path:
            raise BundleRefuse(f"경로가 {_amount(max_path)}를 넘습니다. 더 짧은 경로로 다시 푸시하세요")
        kind, data = _classify(head, path, max_file)
        if kind == "deleted":
            deleted.append(path)
            continue
        unpacked += len(data)
        if unpacked > max_unpacked:
            raise BundleRefuse(f"풀린 묶음이 {_amount(max_unpacked)}를 넘습니다. 나눠서 푸시하세요")
        files.append((path, data))
    manifest = _manifest(head, files, deleted)
    if unpacked + len(manifest) > max_unpacked:
        raise BundleRefuse(f"풀린 묶음이 {_amount(max_unpacked)}를 넘습니다. 나눠서 푸시하세요")
    blob = _pack(manifest, files)
    if len(blob) > max_compressed:
        raise BundleRefuse(f"압축한 묶음이 {_amount(max_compressed)}를 넘습니다. 나눠서 푸시하세요")
    return blob


def _error_token(res):
    if not isinstance(res, dict):
        return ""
    for key in ("detail", "error_code"):
        val = res.get(key)
        if isinstance(val, str) and _ERROR_CODE.fullmatch(val):
            return val
    return ""


def _put_bundle(core, env, head, paths, res):
    upload = res.get("bundle_upload")
    if not isinstance(upload, str) or not upload.startswith("/"):
        deny("묶음 업로드 경로가 올바르지 않습니다 (Fail-Closed)")
    try:
        blob = build_bundle(env, head, paths)
    except BundleRefuse as exc:
        deny(str(exc))
    digest = hashlib.sha256(blob).hexdigest()
    code, put_res = core.call(
        "PUT", upload, blob, "application/gzip", {"X-CodeGate-Bundle-SHA256": digest},
    )
    if code not in (200, 202):
        token = _error_token(put_res)
        extra = f" {token}" if token else ""
        deny(f"묶음 업로드 실패 (HTTP {code}){extra}")


def check_ref(core, env, old, new, ref):
    if new == ZERO:
        say(f"{ref}: 삭제 요청 - 검사 대상 아님")
        return
    review_block = [x.strip() for x in env.get("GATE_REVIEW_BLOCK_REFS", "refs/heads/main,refs/heads/master").split(",") if x.strip()]
    commits = new_commits(old, new, ref in review_block)
    if not commits:
        say(f"{ref}: 새 커밋 없음 - 통과")
        return
    if len(commits) > MAX_COMMITS:
        deny(f"{ref}: 한 번에 커밋 {len(commits)}개 (상한 {MAX_COMMITS}). 나눠서 푸시하세요")
    files = sorted({p for c in commits for p in commit_files(c)})
    if len(files) > MAX_FILES:
        deny(f"{ref}: 바뀐 파일 {len(files)}개 (상한 {MAX_FILES}). 나눠서 푸시하세요")
    req = build_request(env, old, new, ref, commits, files)
    body = json.dumps(req, ensure_ascii=False).encode()
    say(f"{ref}: 커밋 {len(commits)}개, 파일 {len(files)}개 검사 요청 ({new[:12]})")
    code, res = core.call("POST", "/api/v1/code-gate/scan", body)
    if code == 401:
        deny("게이트 인증 실패(서명·시계). 관리자에게 알려 주세요")
    if code not in (200, 202) or "run_id" not in res:
        deny(f"게이트 응답 이상 (HTTP {code}): {str(res.get('detail', ''))[:200]}")
    run_id = res["run_id"]
    if res.get("bundle_required") is True:
        _put_bundle(core, env, new, files, res)
    deadline = time.time() + int(env.get("GATE_TIMEOUT_SECONDS", "90"))
    while not res.get("decision"):
        if time.time() > deadline:
            deny(f"판정 시간 초과 (run {run_id}) - Fail-Closed")
        time.sleep(2)
        code, res = core.call("GET", f"/api/v1/code-gate/runs/{run_id}")
        if code != 200:
            deny(f"판정 조회 실패 (HTTP {code}, run {run_id})")
    decision = res["decision"]
    reasons = res.get("reasons") or []
    say(f"판정: {decision}  (run {run_id})")
    for r in reasons[:10]:
        say(f"  - {r}")
    if decision == "PASS":
        return
    if decision == "REVIEW" and ref not in review_block:
        say("검토 필요 판정이지만 작업 브랜치라 경고와 함께 통과합니다. 병합 전에 확인 받으세요")
        return
    if decision == "REVIEW":
        deny("보호 브랜치에는 검토 필요(REVIEW) 판정 코드를 올릴 수 없습니다. 작업 브랜치로 올리고 검토를 받으세요")
    if decision == "ERROR":
        deny(f"분석 오류로 판정 불가 (Fail-Closed): {res.get('error_code')}")
    deny("보안 정책 위반으로 차단되었습니다 (BLOCK)")


def main():
    env = dict(os.environ)
    if env.get("GITEA_REPO_IS_WIKI") == "true":
        return 0
    env.update(load_env(env.get("GATE_ENV_FILE", "/etc/commissar/gate.env")))
    if not env.get("GATE_HMAC_SECRET"):
        deny("GATE_HMAC_SECRET 없음 (설정 확인)")
    if not env.get("GITEA_PUSHER_NAME"):
        deny("푸시한 사람 정보(GITEA_PUSHER_NAME)가 없습니다. Gitea 훅으로만 실행하세요")
    core = Core(env.get("GATE_API_URL", "http://127.0.0.1:8088"), env["GATE_HMAC_SECRET"])
    lines = [l.split() for l in sys.stdin.read().splitlines() if l.strip()]
    for parts in lines:
        if len(parts) != 3:
            deny("훅 입력 형식 오류")
        check_ref(core, env, *parts)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # 예상 못 한 오류도 거부 (Fail-Closed)
        say(f"내부 오류 (Fail-Closed): {type(e).__name__}")
        sys.exit(1)
# END OF gate_cli.py
