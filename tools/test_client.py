"""
Core 수동 시험 클라이언트 (표준 라이브러리 + gate_cli.build_bundle)
사용:
  GATE_API_URL=http://<core-host>:8088 GATE_HMAC_SECRET=... python3 tools/test_client.py <시나리오>
시나리오: pass | env | tamper | admin-tamper | dup | badsig | bundle-ok | bundle-traversal | bundle-mismatch
  bundle-* 는 --repo <로컬 git> --head <40자 sha> 가 필요하다.
  서버가 bundle_required 를 주지 않으면(off) 묶음을 만들지 않고 지금처럼 폴링만 한다.
"""
import argparse
import gzip
import hashlib
import hmac
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

URL = os.environ.get("GATE_API_URL", "http://127.0.0.1:8088").rstrip("/")
SECRET = os.environ["GATE_HMAC_SECRET"].encode()


def sign(ts, method, path, body):
    return hmac.new(SECRET, f"{ts}\n{method}\n{path}\n".encode() + body, hashlib.sha256).hexdigest()


def call(method, path, body=b"", bad=False, content_type="application/json", extra=None):
    ts = str(int(time.time()))
    sig = sign(ts, method, path, body)
    if bad:
        sig = "0" * 64
    headers = {"Content-Type": content_type, "X-CodeGate-Timestamp": ts, "X-CodeGate-Signature": sig}
    if extra:
        headers.update(extra)
    req = urllib.request.Request(URL + path, data=body if method in ("POST", "PUT") else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def _brief(res):
    if not isinstance(res, dict):
        return res
    keys = ("run_id", "status", "decision", "reasons", "error_code", "detail", "bundle_sha256", "bundle_required", "bundle_upload")
    return {k: res[k] for k in keys if k in res}


def payload(files, user="dev01", key=None, head=None):
    sha = head or (uuid.uuid4().hex + "abcdefgh")
    return {
        "trigger": {"event_type": "PUSH"},
        "repository": {"scm_provider": "GITEA", "repository_id": "1", "owner": "example-owner",
                       "name": "qa-dummy", "visibility": "PRIVATE"},
        "revision": {"head_sha": sha, "source_ref": "refs/heads/main", "changed_files": files},
        "initiator": {"username": user, "actor_type": "HUMAN"},
        "execution": {"ci_provider": "GITEA_HOOK", "pipeline_id": "pre-receive", "ci_run_id": sha[:12],
                      "runner_type": "SELF_HOSTED"},
        "gate": {"gate_stage": "PRE_MERGE"},
        "authentication": {"auth_provider": "GITEA", "auth_method": "NONE"},
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "tracking": {"idempotency_key": key or f"test:{sha}"},
        "github_native_security": {"enabled": False},
    }


def _gate():
    path = Path(__file__).resolve().parents[1] / "core" / "gate_cli" / "gate_cli.py"
    spec = importlib.util.spec_from_file_location("gate_cli", path)
    if spec is None or spec.loader is None:
        print("gate_cli.py 를 찾지 못했습니다")
        sys.exit(1)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _commit_paths(repo, head):
    env = dict(os.environ, GIT_LITERAL_PATHSPECS="1")
    result = subprocess.run(
        ["git", "diff-tree", "-z", "--no-commit-id", "--name-only", "-r", "-m", "--root", head],
        cwd=repo, env=env, capture_output=True, check=False,
    )
    if result.returncode != 0:
        print("git diff-tree 실패")
        sys.exit(1)
    text = result.stdout.decode("utf-8", "surrogateescape")
    return [item for item in text.split("\0") if item]


def _put_built(upload, repo, head, files):
    gate = _gate()
    previous = os.getcwd()
    try:
        os.chdir(repo)
        try:
            blob = gate.build_bundle({}, head, files)
        except gate.BundleRefuse as exc:
            print(f"묶음 만들기 거부: {exc}")
            return None
        except Exception as exc:  # noqa: BLE001  경로·내용이 새지 않게 종류만 보여 준다
            print(f"묶음 만들기 실패 (Fail-Closed): {type(exc).__name__}")
            return None
    finally:
        os.chdir(previous)
    return _put_bytes(upload, blob)


def _put_bytes(upload, blob):
    digest = hashlib.sha256(blob).hexdigest()
    code, res = call(
        "PUT", upload, blob, content_type="application/gzip",
        extra={"X-CodeGate-Bundle-SHA256": digest},
    )
    print("PUT ", code, _brief(res))
    return code


def _traversal_blob(head):
    """경로를 벗어나는 묶음. 성공 경로의 build_bundle 과는 별개다."""
    manifest = json.dumps({
        "bundle_version": "1",
        "head_sha": head,
        "files": [{"path": "../evil", "sha256": "ab" * 32, "size": 1}],
        "deleted": [],
    }, separators=(",", ":"), sort_keys=True).encode()
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo(".commissar-bundle.json")
        info.size = len(manifest)
        info.mtime = 0
        info.mode = 0o644
        info.uid = 0
        info.gid = 0
        tf.addfile(info, io.BytesIO(manifest))
    return raw.getvalue()


def _upload(res, request, repo, head, hostile=None, files=None):
    upload = res.get("bundle_upload")
    if not isinstance(upload, str) or not upload.startswith("/"):
        print("묶음 업로드 경로가 없습니다")
        return None
    if not repo or not head:
        print("bundle_required 인데 --repo 와 --head 가 없습니다")
        return None
    if hostile == "traversal":
        return _put_bytes(upload, _traversal_blob(head))
    paths = files if files is not None else request["revision"]["changed_files"]
    return _put_built(upload, repo, head, paths)


def scan(p, bad=False, repo=None, head=None, hostile=None, bundle_files=None):
    body = json.dumps(p).encode()
    code, res = call("POST", "/api/v1/code-gate/scan", body, bad)
    print("POST", code, _brief(res) if res.get("bundle_required") else res)
    if code == 202 and res.get("bundle_required") is True:
        put_code = _upload(res, p, repo, head, hostile, bundle_files)
        if put_code not in (200, 202, 400):
            return res
    if code == 202:
        for _ in range(45):
            time.sleep(2)
            c, r = call("GET", f"/api/v1/code-gate/runs/{res['run_id']}")
            if r.get("decision"):
                print("GET ", c, {k: r[k] for k in ("status", "decision", "reasons", "error_code") if k in r})
                return r
        print("시간 초과 → Fail-Closed")
    return res


def _require_repo(args):
    if not args.repo or not args.head:
        print("이 시나리오는 --repo 와 --head 가 필요합니다")
        sys.exit(2)


def main(argv):
    parser = argparse.ArgumentParser(description="커밋사르 Core 수동 시험")
    parser.add_argument("scenario", nargs="?", default="pass")
    parser.add_argument("--repo", help="묶음을 읽을 로컬 git 작업 트리")
    parser.add_argument("--head", help="묶음의 head sha (40자)")
    args = parser.parse_args(argv)
    scenario = args.scenario
    repo, head = args.repo, args.head
    if scenario == "pass":
        scan(payload(["automation/test_login.py", "README.md"], head=head), repo=repo, head=head)
    elif scenario == "env":
        scan(payload(["config/.env", "src/app.py"], head=head), repo=repo, head=head)
    elif scenario == "tamper":
        scan(payload([".gitea/workflows/test.yml"], user="dev01", head=head), repo=repo, head=head)
    elif scenario == "admin-tamper":
        scan(payload([".gitea/workflows/test.yml"], user=os.environ.get("ADMIN_USER", "admin"), head=head), repo=repo, head=head)
    elif scenario == "dup":
        p = payload(["README.md"], key="test:fixed-dup-key", head=head)
        scan(p, repo=repo, head=head)
        scan(payload(["README.md"], key="test:fixed-dup-key", head=head), repo=repo, head=head)
    elif scenario == "badsig":
        scan(payload(["README.md"], head=head), bad=True, repo=repo, head=head)
    elif scenario == "bundle-ok":
        _require_repo(args)
        files = _commit_paths(repo, head)
        if not files:
            print("이 커밋에서 바뀐 파일이 없습니다")
            sys.exit(1)
        scan(payload(files, head=head), repo=repo, head=head)
    elif scenario == "bundle-traversal":
        _require_repo(args)
        files = _commit_paths(repo, head) or ["README.md"]
        scan(payload(files, head=head), repo=repo, head=head, hostile="traversal")
    elif scenario == "bundle-mismatch":
        _require_repo(args)
        files = _commit_paths(repo, head)
        if not files:
            print("이 커밋에서 바뀐 파일이 없습니다")
            sys.exit(1)
        scan(payload(["not-in-this-commit.txt"], head=head), repo=repo, head=head, bundle_files=files)
    else:
        print(f"알 수 없는 시나리오: {scenario}")
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
# END OF test_client.py
