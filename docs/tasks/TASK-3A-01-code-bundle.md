# TASK-3A-01 · 검사 대상 코드 묶음 전송 (Core 0.3)

- 담당(사람): PART 3A (core 팀) · 리뷰: core 팀 (+ `modules/p1` 영향 부분은 p1 팀)
- 상태: 착수 가능 (아래 "확정한 설계" 기준) · 관련 제안: [docs/proposals/v1.2.4-code-bundle.md](../proposals/v1.2.4-code-bundle.md)
- 이 문서는 **AI 코딩 에이전트에게 그대로 넘기는 작업 지시서**다. 사람도 같은 문서로 리뷰한다.

---

## 0. 에이전트에게 붙일 시작 프롬프트

```text
너는 이 저장소(Aleph-project, 커밋사르 Commissar)의 PART 3A(Core·CI 연동) 작업을 맡은 코딩 에이전트다.
1) AGENTS.md 와 docs/AI_PROMPT_PACKAGE.md 의 "0. 공통 시스템 컨텍스트"를 먼저 읽고 따른다.
2) 그다음 docs/tasks/TASK-3A-01-code-bundle.md 전체를 읽고, 그 문서의 "확정한 설계"와 "수정 허용 범위"만 따른다.
3) 문서와 코드가 다르면 코드를 근거로 하되, 다른 점을 PR 설명에 적는다. 문서에 없는 설계 결정이 필요하면
   구현하지 말고 PR 설명의 "결정 필요" 항목에 선택지와 추천을 적는다.
4) 브랜치는 ai/core-code-bundle, 커밋 끝에 AI-Assisted-By: <도구>. PR 은 만들되 승인·병합하지 않는다.
5) 실제 키·내부 IP·실제 시크릿·악성 샘플을 코드·테스트·문서에 넣지 않는다. 시험 데이터는 가짜 값만.
```

---

## 1. 배경 (왜 필요한가)

커밋사르는 Git 푸시가 **저장소에 들어가기 전에** 막는 게이트다.

```
개발자 git push
  → Gitea pre-receive 훅 (hooks/pre-receive.d/commissar → core/gate_cli/gate_cli.py)
  → HMAC 서명 요청 POST /api/v1/code-gate/scan  (매니저의 commissar-core)
  → prescan(파일 이름 기반 입구 차단) → PART 1 정적 분석 → PART 2A AI → PART 2B 판정
  → PASS 면 푸시 허용 / BLOCK·ERROR 면 거부 (Fail-Closed)
  → 판정 기록은 Outbox 워커가 Wazuh(events.json)·Shuffle(Discord)로 전달
```

**지금의 한계:** `CodeGateRequest`(정본 v1.2.3, `extra="forbid"`)에는 바뀐 파일 **목록**만 있고 **내용**이 없다.
그래서 Core 는 `.env` 같은 파일 이름·게이트 파일 변경만 잡을 수 있고, PART 1 스캐너(Semgrep·Gitleaks)는 검사할 코드가 없다.
`ScanContext.workspace` 가 항상 `None` 이고, PART 1 `modules/p1/analyzer.py` 는 이때 `P1_WORKSPACE_UNAVAILABLE` 로 FAILED 를 돌려준다.

**Core 가 저장소에서 직접 가져올 수 없는 이유:** pre-receive 단계의 커밋은 Gitea 의 임시 격리 공간(quarantine)에만 있어
외부에서 SHA 로 꺼낼 수 없다. 그래서 **gate_cli 가 코드를 묶어서 Core 로 올려야** 한다.

---

## 2. 목표 / 범위

### 목표
1. gate_cli 가 이번 푸시의 바뀐 파일 내용(head 커밋 기준)을 **tar.gz 묶음**으로 만들어 Core 에 올린다.
2. Core 가 묶음을 **신뢰하지 않는 입력**으로 검증한 뒤 작업 디렉터리에 풀고, `ScanContext.workspace` 로 PART 1 에 넘긴다.
3. 판정이 끝나면(성공·실패·예외 모두) 작업 디렉터리를 지운다.
4. 묶음이 없거나, 늦거나, 규칙을 어기면 **ERROR(Fail-Closed)** 로 끝난다.

### 범위 밖 (이번 작업에서 하지 않음)
- PART 1 스캐너 실행 환경(Docker 접근) 연결 → [§8 결정 필요](#8-결정-필요-사람이-정함) 참고. 이번 작업 후에도 Core 의 기본 분석기는 스텁이다.
- PART 1 결과 정규화(FindingBundle 변환), PART 2A/2B 실제 모듈
- 정본(`contracts/`) 변경. **API 하나를 추가해서 해결하고 정본은 그대로 둔다.**
- 매니저·에이전트 서버 배포 (사람이 한다, [§9](#9-배포-사람이-함-참고용))

---

## 3. 확정한 설계

### 3.1 흐름
```
1) gate_cli → POST /api/v1/code-gate/scan        (CodeGateRequest, 지금과 동일)
   ← prescan 차단이면    200 {"run_id", "status":"COMPLETED", "decision":"BLOCK", ...}   (묶음 불필요, 지금과 동일)
   ← 아니면              202 {"run_id", "status":"QUEUED", "bundle_required": true,
                               "bundle_upload": "/api/v1/code-gate/runs/{run_id}/bundle"}
2) gate_cli → PUT  /api/v1/code-gate/runs/{run_id}/bundle
              Content-Type: application/gzip
              X-CodeGate-Timestamp / X-CodeGate-Signature  (기존과 같은 HMAC, 본문 = 묶음 바이트 그대로)
   ← 202 {"run_id", "status":"QUEUED", "bundle_sha256": "<Core 가 계산한 값>"}
3) Core: 검증 → 작업 디렉터리에 풀기 → process_run(workspace=...) 시작
4) gate_cli → GET /api/v1/code-gate/runs/{run_id}  (2초 간격 폴링, 지금과 동일)
```
- `RunStatus` 에 새 값을 추가하지 **않는다**. 묶음을 기다리는 동안도 DB 상태는 `RUNNING`, 응답 `status` 는 `"QUEUED"` 로 둔다.
- 202 응답의 `bundle_required`, `bundle_upload` 는 **API 응답 필드**이지 정본 모델이 아니다(정본 변경 아님).

### 3.2 묶음 형식
- gzip 으로 압축한 **POSIX tar**. 파일 경로는 저장소 루트 기준 상대 경로(`/` 구분).
- 내용은 **head_sha 시점의 파일 전체**(diff 아님). `revision.changed_files` 중 삭제된 파일은 내용 없이 매니페스트에만 적는다.
- 묶음 맨 앞에 매니페스트 **`.commissar-bundle.json`** (UTF-8 JSON) 을 넣는다.
  ```json
  {
    "bundle_version": "1",
    "head_sha": "<40자 hex, CodeGateRequest.revision.head_sha 와 같아야 함>",
    "files":   [ {"path": "src/app.py", "sha256": "<hex>", "size": 1234} ],
    "deleted": [ "old/config.yml" ]
  }
  ```
- 바이너리 파일도 그대로 넣는다(내용은 실행하지 않고 해시·스캔만 한다. 나중에 VirusTotal 해시 조회는 **Core 가 직접 계산한 해시**로 한다).

### 3.3 상한 (넘으면 Fail-Closed)
| 항목 | 값 | gate_cli | Core |
|---|---|---|---|
| 압축된 묶음 크기 | 5 MiB | 올리기 전에 거부 | 본문 읽을 때 거부(413) |
| 풀린 전체 크기 | 20 MiB | 거부 | 풀면서 누적 계산, 넘으면 중단 |
| 파일 수(매니페스트 files + deleted) | 500 | 거부 | 거부 |
| 파일 하나 크기 | 1 MiB | 거부 | 거부 |
| 경로 길이 | 400 바이트 | 거부 | 거부 |
| 묶음 업로드 대기 | 60초 (scan 202 뒤부터) | - | 지나면 ERROR `BUNDLE_TIMEOUT` |

환경변수로 바꿀 수 있게 하되(예: `GATE_BUNDLE_MAX_BYTES`), 기본값은 위 표와 같게 한다.

### 3.4 Core 검증 규칙 (모두 통과해야 풀기 시작)
묶음은 **악의적일 수 있는 입력**이다. 아래 중 하나라도 어기면 묶음을 버리고 해당 run 을 ERROR 로 마감한다.
1. HMAC 서명·타임스탬프 검증(기존 `verify_signature` 재사용). 경로의 `run_id` 가 존재하고, 상태가 묶음 대기 중이어야 한다.
   같은 run 에 두 번째 묶음이 오면 409.
2. 압축 크기 상한, gzip 해제 중 누적 크기 상한(압축 폭탄 방지). tar 를 **스트리밍**으로 읽고 전체를 메모리에 올리지 않는다(Core 메모리 128 MiB).
3. tar 항목은 **일반 파일만** 허용. 디렉터리 항목은 무시. 심볼릭 링크·하드 링크·장치 파일·FIFO 는 거부.
4. 경로: 절대 경로, `..` 구성요소, 빈 구성요소, 역슬래시, NUL·제어 문자, 중복 경로 거부. `.git/` 로 시작하는 경로 거부.
5. 매니페스트가 첫 항목이어야 하고, `head_sha` 가 요청과 같아야 한다.
6. 매니페스트 `files ∪ deleted` 가 요청의 `revision.changed_files` 와 **정확히 같은 집합**이어야 한다(빠뜨리거나 더하면 거부).
7. 풀린 각 파일의 크기·sha256 이 매니페스트와 같아야 한다. **해시는 Core 가 직접 계산**한다.
8. 풀기는 `os.open(..., O_CREAT | O_EXCL | O_NOFOLLOW)` 로, 권한은 파일 0o400 / 디렉터리 0o500(풀기가 끝난 뒤). 실행 비트는 주지 않는다.
9. 묶음 내용·파일 이름을 로그나 예외 메시지·HTTP 응답에 넣지 않는다(시크릿 반사 방지). 실패 사유는 코드만:
   `BUNDLE_TOO_LARGE`, `BUNDLE_BAD_ARCHIVE`, `BUNDLE_BAD_ENTRY`, `BUNDLE_MANIFEST_MISMATCH`, `BUNDLE_HASH_MISMATCH`, `BUNDLE_TIMEOUT`.

### 3.5 작업 디렉터리
- 위치: 환경변수 `COMMISSAR_WORKSPACE_ROOT` (기본 `/var/lib/commissar/ws`), run 마다 `<root>/<run_id>/`.
- **중요:** PART 1 은 이 경로를 `docker run --mount type=bind,source=<경로>` 로 넘긴다. 그래서 이 디렉터리는
  Core 컨테이너 안의 tmpfs 가 아니라 **호스트와 같은 경로로 연결한 bind mount** 여야 한다(호스트 Docker 데몬이 같은 경로를 봐야 함).
  `docker-compose.example.yml` 에 `- /var/lib/commissar/ws:/var/lib/commissar/ws` 볼륨을 추가하고 주석으로 이유를 적는다.
- 정리: `process_run` 의 `finally` 에서 `shutil.rmtree`. Core 시작 시(lifespan) 남은 디렉터리도 지운다(이전 실행이 죽은 경우).
- 디렉터리 생성 실패·디스크 부족은 ERROR `WORKSPACE_ERROR`.

### 3.6 하위 호환
- 환경변수 `COMMISSAR_BUNDLE_MODE` = `off`(**기본**) | `required`.
  - `off`: 0.2 와 똑같이 동작(묶음 없이 바로 `process_run`, workspace=None).
  - `required`: 위 흐름. 묶음이 60초 안에 안 오면 ERROR.
  - **기본값을 `off` 로 두는 이유:** 운영 중인 게이트(commissar-agent 의 gate_cli)는 통합 시기까지 옛 버전이다.
    기본이 `required` 면, 통합 전에 다른 이유로 Core 를 다시 빌드하는 순간 모든 푸시가 묶음 대기 시간 초과로 막힌다.
    통합 때 gate_cli 를 먼저 바꾸고 Core 에 `COMMISSAR_BUNDLE_MODE=required` 를 켠다.
  - gate_cli 는 scan 응답에 `bundle_required` 가 없으면(= `off`) 묶음을 만들지 않고 지금처럼 폴링만 한다. 그래서 새 gate_cli 는 옛 Core 와도 동작한다.
- `tools/test_client.py` 는 묶음을 올리도록 고친다(시나리오에 `bundle-ok`, `bundle-traversal`, `bundle-mismatch` 추가).

### 3.7 gate_cli 변경 (`core/gate_cli/gate_cli.py`, 표준 라이브러리만)
1. scan 응답이 `bundle_required: true` 면 묶음을 만들어 PUT 한다. 그 외 흐름(폴링·판정 처리·Fail-Closed)은 그대로.
2. 파일 내용은 격리 공간을 볼 수 있는 git 명령으로 읽는다: `git cat-file -p <head_sha>:<path>` (훅 환경의 `GIT_*` 변수를 그대로 둔다).
   head 에 없는 경로는 `deleted` 로 분류(`git cat-file -e` 로 확인).
3. 묶음은 메모리 대신 `tempfile.TemporaryDirectory()` 안에서 만들고 끝나면 지운다. tar 항목의 mtime·uid·gid·uname 은 고정값(0, "")으로 넣어 재현 가능하게 한다.
4. 상한을 넘으면 업로드하지 않고 사용자에게 이유를 보여 준 뒤 푸시를 거부한다.
5. 기존 상한(커밋 200개, 파일 500개)·멱등키 규칙·REVIEW 처리 규칙은 바꾸지 않는다.

### 3.8 Core 변경 위치
- 새 파일 `core/app/bundle.py`: 묶음 검증·풀기·정리 함수(순수 함수 위주, 테스트하기 쉽게).
- `core/app/main.py`:
  - scan 엔드포인트: prescan 통과 시 `required` 모드면 `process_run` 을 바로 시작하지 않고 "묶음 대기"로 등록하고 202 에 `bundle_upload` 를 담는다.
    대기 등록은 메모리(`S.pending: dict[run_id, deadline]`)로 충분하다. Core 가 재시작되면 대기 중이던 run 은 시간 초과로 ERROR 가 된다(lifespan 에서 정리).
  - 새 엔드포인트 `PUT /api/v1/code-gate/runs/{run_id}/bundle`
  - `process_run(req, run_id, workspace)` 로 인자 추가, `finally` 에서 정리
  - 60초 타이머: 대기 중 run 을 주기적으로 확인해 `BUNDLE_TIMEOUT` ERROR 로 마감(`finalize` 재사용, 판정은 `DecisionOutcome(decision=ERROR, error_code=...)`).
- 판정 기록·Outbox·Wazuh 경로는 바꾸지 않는다. ERROR 판정은 이미 Wazuh 100403, Discord 알림으로 간다.

---

## 4. 수정 허용 범위

AGENTS.md 는 `core/app/main.py` 등 수정을 막고 있다. **이 작업은 core 담당자가 지시한 PART 3A 작업이므로 아래 파일만 예외로 수정을 허용한다.**

| 허용 | 파일 |
|---|---|
| 새로 만들기 | `core/app/bundle.py`, `tests/test_bundle.py`, `tests/test_gate_cli_bundle.py` |
| 수정 | `core/app/main.py`, `core/gate_cli/gate_cli.py`, `tools/test_client.py`, `docker-compose.example.yml`, `.env.example`, `docs/proposals/v1.2.4-code-bundle.md`(결정 반영), 이 문서의 "진행 기록" 절 |
| **수정 금지** | `contracts/`, `core/app/interfaces.py`, `core/app/prescan.py`, `modules/`, `.github/`, `AGENTS.md`, 에이전트 지시 파일, `wazuh/` |

`interfaces.py` 의 `ScanContext.workspace` 주석은 지금 그대로 맞다(이미 Optional[Path]). 바꿀 필요가 없다.

---

## 5. 보안 체크리스트 (PR 에 하나씩 체크)
- [ ] tar 항목: 일반 파일만, 링크·장치 거부, 경로 검증(절대·`..`·`.git/`·제어 문자·중복)
- [ ] 압축 폭탄: 풀면서 누적 크기·파일 수 검사, 스트리밍 처리
- [ ] 매니페스트 ↔ changed_files 집합 일치, head_sha 일치, Core 가 직접 계산한 sha256 일치
- [ ] `O_EXCL|O_NOFOLLOW` 로 생성, 실행 비트 없음, 풀기 후 읽기 전용
- [ ] 작업 디렉터리는 모든 경로(성공·실패·예외·시간 초과)에서 지워짐, 시작 시 잔여물 정리
- [ ] 묶음 내용·파일 이름이 로그·예외·응답에 없음(실패는 코드만)
- [ ] 묶음 업로드도 HMAC 서명 검증, 두 번째 업로드 409, 없는 run 404
- [ ] 묶음은 절대 실행하지 않음(import·eval·subprocess 로 내용 실행 금지)
- [ ] gate_cli: 임시 디렉터리 정리, 상한 초과 시 업로드 안 함, Fail-Closed 유지

---

## 6. 테스트 (필수)
CI(`.github/workflows/ci.yml` 의 `pytest -q`)에서 DB 없이 돌아가야 한다.

**`tests/test_bundle.py`** (Core 쪽 순수 함수)
- 정상 묶음 → 풀린 파일 내용·해시 일치, 권한 0o400
- 거부되어야 하는 경우마다 시험 하나씩: `../evil`, `/etc/x`, `a/../../b`, 심볼릭 링크, 하드 링크, 장치 파일, 중복 경로, `.git/config`,
  매니페스트 없음/두 번째 위치, head_sha 불일치, changed_files 보다 많거나 적음, sha256 불일치, 파일 하나 1 MiB 초과,
  파일 수 초과, 풀린 크기 초과(고압축 묶음), 깨진 gzip
- 실패 메시지에 파일 이름·내용이 들어가지 않는지 확인

**`tests/test_gate_cli_bundle.py`**
- 임시 bare 저장소 + pre-receive 훅으로 gate_cli 를 실행하고, 표준 라이브러리 `http.server` 로 만든 가짜 Core 가
  scan → 202(bundle_required) → PUT 묶음 → GET 판정 흐름을 흉내 낸다(실제 HMAC 서명 검증 포함).
- 확인: 추가·수정 파일은 내용 포함, 삭제 파일은 `deleted`, 새 브랜치 첫 푸시, 상한 초과 시 업로드 없이 거부, 가짜 Core 가 꺼져 있으면 거부.

**선택(로컬 통합, `COMMISSAR_TEST_PG` 가 있을 때만 실행)**
- 실제 PostgreSQL 에 정본 스키마 + 02_hardening 을 넣고, `commissar_app` 계정으로 Core 를 띄워 test_client 시나리오 전체를 확인.
  CI 에서는 이 환경변수가 없으므로 건너뛴다(기존 시험을 약하게 만드는 skip 이 아니라 새로 추가하는 선택 시험).

기존 시험(2026-12-29 기준 33개)은 그대로 통과해야 한다.

---

## 7. 완료 조건 (사람이 확인)
1. `pytest -q` 통과(기존 33개 + 새 시험), CI 의 contract-tests·secret-scan·CodeQL 통과
2. 기본(`off`)에서 기존 test_client 시나리오(pass/env/tamper/admin-tamper/dup/badsig) 결과가 0.2 와 같다 (= main 에 병합돼도 운영에 영향 없음)
3. `COMMISSAR_BUNDLE_MODE=required` 에서 (로컬 통합 시험 또는 가짜 Core 시험으로):
   - 정상 푸시 → 묶음 업로드 → 스텁 분석기가 workspace 를 받음(로그나 시험으로 확인) → PASS
   - `.env` 포함 푸시 → prescan BLOCK, 묶음 요청 없음(지금과 같음)
   - 묶음을 안 올리면 60초 뒤 ERROR `BUNDLE_TIMEOUT`, gate_cli 는 거부
   - 경로 조작 묶음 → ERROR `BUNDLE_BAD_ENTRY`
   - 판정 뒤 `<root>/<run_id>/` 가 남아 있지 않음
4. PR 설명에 §5 체크리스트와 "결정 필요" 항목(있으면)을 적었다

---

## 8. 결정 필요 (사람이 정함)

### 8.1 PART 1 스캐너를 어디서 실행할까 — 이번 작업 다음 단계의 핵심
`modules/p1/scanner_runner.py` 는 `docker run --network=none --read-only ...` 로 Semgrep·Gitleaks 를 실행한다.
그런데 Core 컨테이너에는 Docker CLI·데몬 접근이 없고(`read_only`, `cap_drop: ALL`, docker.sock 없음), 이건 **의도한 보안 설정**이다.

| 선택지 | 내용 | 장점 | 단점 |
|---|---|---|---|
| A. 스캐너 전용 서비스(권장) | 매니저에 `commissar-scanner` 컨테이너를 따로 두고, Semgrep·Gitleaks **바이너리를 그 이미지에 설치**해 직접 실행(Docker 안의 Docker 없음). Core 는 내부 네트워크로 "이 run 의 작업 디렉터리를 검사해 줘"만 요청 | Core 권한 그대로, 스캐너만 격리(network 없음, read_only) | PART 1 의 `docker run` 방식을 "바이너리 실행" 방식으로 바꿔야 함(p1 팀 협의) |
| B. rootless Docker 소켓을 Core 에 연결 | 매니저에 스캐너 전용 rootless Docker 를 두고 그 소켓만 Core 에 마운트 | PART 1 코드 그대로 | Core 가 컨테이너를 띄울 수 있게 됨(rootless 라 root 와 같지는 않음). 작업 디렉터리 경로를 rootless 데몬이 읽을 수 있어야 함 |
| C. 일반 docker.sock 연결 | | 가장 쉬움 | Core 탈취 = 매니저 root. **하지 않는다** |

→ 이번 작업(TASK-3A-01)은 어느 쪽이든 쓸 수 있게 **작업 디렉터리를 호스트 경로 bind mount 로** 만든다. 실행 위치는 팀 회의에서 정하고 TASK-3A-02 로 진행.

### 8.2 PART 1 정규화
지금 PART 1 은 스캐너가 탐지를 내면 `P1_FINDINGS_REQUIRE_NORMALIZATION` 으로 FAILED 를 돌려준다(결과를 FindingBundle 로 바꾸기 전까지는 통과시키지 않는 안전 장치).
그래서 PART 1 을 연결해도 당분간 "탐지 있음 = ERROR" 로 막힌다. BLOCK 으로 정확히 나오려면 p1 팀의 정규화 작업이 필요하다.

### 8.3 상한 값
§3.3 의 값은 시연 규모(작은 웹 프로젝트) 기준이다. 실제 팀 저장소에 맞춰 조정할지 정한다.

---

## 9. 배포 (사람이 함, 참고용)
에이전트는 하지 않는다. **PART 1~4 가 모두 병합된 통합 시기에** core 담당자가 한 번에 한다.
그 전까지 운영 게이트는 0.2 그대로이며, main 을 받아 Core 를 다시 빌드하더라도 기본 `off` 라 동작이 바뀌지 않는다.
1. 매니저: `/var/lib/commissar/ws` 생성(소유 10001:10001, 700) → compose 에 bind mount 추가 → `/opt/commissar/src` 에서 `git pull` → `docker compose up -d --build commissar-core commissar-worker`
2. commissar-agent: 새 gate_cli 를 `/opt/commissar-gate/gate_cli.py`(root 755) 로 교체, sha256 확인
3. 순서: commissar-agent gate_cli 교체 **먼저** → 매니저 core 에 `COMMISSAR_BUNDLE_MODE=required` 추가 → Core 재생성
4. gate-test 레포로 §7-3 시나리오와 각 파트 시나리오 확인 → 이상 없으면 dummy 레포에서도 확인
5. 골든 점검 스크립트(`/root/golden/golden-check-*.sh`) 실행 → WARN 0 → 필요하면 새 골든 스냅샷

---

## 10. 참고 파일
- 정본: `contracts/models_v1_2_3.py`(CodeGateRequest, RunStatus, Decision), `contracts/schema_v1_2_3.sql`
- 모듈 규격: `core/app/interfaces.py`(ScanContext.workspace)
- Core: `core/app/main.py`(scan, process_run, finalize, verify_signature), `core/app/prescan.py`
- CLI: `core/gate_cli/gate_cli.py`, 훅 래퍼 `core/gate_cli/pre-receive-commissar.sh`
- PART 1: `modules/p1/analyzer.py`, `modules/p1/scanner_runner.py`
- 시험 도구: `tools/test_client.py`, 기존 시험 `tests/`

## 진행 기록
- 2026-12-29 작성(3A). 같은 날 `COMMISSAR_BUNDLE_MODE` 기본값을 `off` 로 변경(통합 시기까지 운영 영향 없게).
- 2026-12-29 기준 main `5ef4b69`, PR #1~#5 모두 병합, 열린 브랜치 없음. `core/app/main.py`·`core/gate_cli/` 는 3A 만, `modules/p1/` 은 p1 만 수정해 왔다. 제안 v1.2.4 의 "결정할 것" 세 가지 중 묶음 내용(전체 파일)·상한·상태값(정본 변경 없이 QUEUED 유지)을 이 문서에서 확정.
- 2026-12-30 1단계 완료 (`bundle.py`, `tests/test_bundle.py`). 검토: `_chmod_tree` 는 파일 0o400·디렉터리 0o500 이고 안쪽부터, `_wipe` 는 `_relax` 부터, `_open_flags` 에 Windows `O_BINARY`.
- 2026-12-30 2단계 완료 (`main.py`, `tests/test_main_bundle.py`). 검토: 대기 중 DB·응답은 QUEUED, 겹친 PUT 은 409 이고 run 을 끝내지 않음, 실패한 PUT 은 만든 폴더를 지움, `accept_bundle` 은 `asyncio.to_thread`, PUT 성공 status 는 RUNNING.
- 2026-12-30 3단계 완료 (`gate_cli.py`, `tests/test_gate_cli_bundle.py`). 검토: `diff-tree -z` 로 한글·공백 경로를 받고, 삭제는 `ls-tree` 가 비었을 때만, 확인 실패는 거부, git 출력은 UTF-8, 리눅스에서는 경로를 UTF-8 바이트로 넘김.
- 2026-12-30 4단계: `tools/test_client.py` 에 bundle-ok·bundle-traversal·bundle-mismatch (묶음은 `gate_cli.build_bundle`), compose 이미지 `commissar-core:0.3` 과 작업 폴더 bind mount, `.env.example` 상한 변수, 제안에 구현 상태.
<!-- END OF TASK-3A-01-code-bundle.md -->
