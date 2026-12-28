#!/usr/bin/env python3
"""
커밋사르 gate_cli (PART 3A) - Gitea pre-receive 훅에서 실행.
표준 입력: "<old-sha> <new-sha> <ref>" 줄들 (git pre-receive 규약)
동작: 새로 들어오는 커밋의 바뀐 파일 목록을 모아 Core /api/v1/code-gate/scan 에 HMAC 서명 요청
      → 202면 runs/{id} 폴링 → 판정에 따라 종료 코드 (0 = 푸시 허용, 1 = 거부)
원칙: Fail-Closed. Core에 닿지 못하거나 시간 초과·형식 오류면 거부한다.
설정: /etc/commissar/gate.env (root:git 640)
  GATE_HMAC_SECRET=...           (필수)
  GATE_API_URL=http://<core-host>:8088
  GATE_TIMEOUT_SECONDS=90        (선택)
  GATE_REVIEW_BLOCK_REFS=refs/heads/main,refs/heads/master   (REVIEW 판정을 거부로 처리할 브랜치)
  GATE_REPO_VISIBILITY=PRIVATE   (선택)
v0.1: 코드 내용은 보내지 않고 파일 목록·커밋 요약만 (코드 묶음 전송은 Core 0.3 / 정본 v1.2.4 제안)
"""
import hashlib, hmac, json, os, subprocess, sys, time
import urllib.request, urllib.error
from datetime import datetime, timezone

VERSION = "gate_cli 0.1"
ZERO = "0" * 40
MAX_FILES = 500
MAX_COMMITS = 200


def say(msg):
    sys.stderr.write(f"[커밋사르] {msg}\n")
    sys.stderr.flush()


def deny(msg):
    say(msg)
    say("푸시가 거부되었습니다.")
    sys.exit(1)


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
    r = subprocess.run(["git", *args], capture_output=True, text=True)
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
    out = git("diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--root", c)
    return [p for p in out.splitlines() if p]


def commit_meta(c):
    out = git("show", "-s", "--format=%an%x00%s", c)
    an, _, subj = out.rstrip("\n").partition("\x00")
    return an, subj


class Core:
    def __init__(self, url, secret):
        self.url, self.secret = url.rstrip("/"), secret.encode()

    def call(self, method, path, body=b""):
        ts = str(int(time.time()))
        sig = hmac.new(self.secret, f"{ts}\n{method}\n{path}\n".encode() + body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(self.url + path, data=body if method == "POST" else None, method=method,
                                     headers={"Content-Type": "application/json", "X-CodeGate-Timestamp": ts,
                                              "X-CodeGate-Signature": sig, "User-Agent": VERSION})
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
