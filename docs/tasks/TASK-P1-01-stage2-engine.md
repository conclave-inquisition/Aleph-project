# TASK-P1-01 — 스캐너 엔진 stage2 (Semgrep + Ruff)

기준 커밋: main `87d2efc` / 브랜치: `ai/p1-engine` / 코드는 채팅으로 전체 파일을 준다. 저장·시험·커밋은 사람이 한다.

## 1. 목적

TASK-3A-02 로 Core 와 스캐너 컨테이너는 연결됐지만 검사 도구가 없다. 이번에 `modules/p1/engine.py:Engine` 을 만들어 **푸시된 코드를 Semgrep 과 Ruff 로 실제로 검사**한다. 규칙은 S1(시한폭탄) 하나뿐이고, 모듈이 끝까지 도는 것을 먼저 확인한다.

**하지 않는 것:** stage1(Gitleaks, 파일 종류), VirusTotal, S2~S7 규칙, 시큐어 코딩 규칙, `contracts/`·`core/app/`·`.github/` 수정, 기존 `analyzer.py`·`scanner_runner.py` 삭제(다음 작업).

## 2. 단계

| 단계 | 줄 파일 | 첨부할 파일 |
|---|---|---|
| 1/2 | `modules/p1/engine.py`, `tests/test_p1_engine.py` | 이 문서, `core/scanner/protocol.py`, `core/scanner/engine.py`, `core/scanner/smoke_engine.py`, S1 규칙과 견본 |
| 2/2 | `modules/p1/requirements-tools.txt`, `core/scanner/Dockerfile` | 이 문서, `core/scanner/Dockerfile`, `core/scanner/requirements.txt`, 1/2 결과 |

S1 규칙은 이미 있다. 새로 쓰지 않는다.
- `modules/p1/rules/semgrep/commissar-sabotage-date-trigger.yaml` (규칙)
- `modules/p1/rules/semgrep/commissar-sabotage-date-trigger.py` (견본. `# ruleid:` 3곳은 걸려야 하고 `# ok:` 3곳은 걸리면 안 된다)

## 3. 직접 확인한 도구 동작 (Semgrep 1.190.0, Ruff 0.17.8)

추측하지 말고 이 표를 따른다. 모두 실제로 돌려 본 결과다.

| 동작 | 그대로 두면 | 대책 |
|---|---|---|
| **규칙의 패턴이 깨져 있어도 종료 코드 0, `errors` 빈 배열, 파일은 `scanned` 에 들어간다** | 검사를 안 했는데 정상으로 보인다 | 4.2절 시작 자체 점검 |
| `tests/`, `.semgrepignore`, `.gitignore` 대상을 건너뛴다 | 테스트 사보타주를 놓친다 | `--x-ignore-semgrepignore-files --no-git-ignore` |
| `# nosemgrep` 으로 탐지가 꺼진다 | 한 줄로 우회 | `--disable-nosem` |
| **1,000,000 바이트가 넘는 파일을 건너뛴다.** 묶음 상한은 1,048,576 이다 | 그 사이 크기로 부풀리면 우회 | `--max-target-bytes 0` |
| 문법이 깨진 Python 을 오류 없이 `scanned` 로 준다. 일부만 깨지면 `PartialParsing` 이 나올 때도 있고 안 나올 때도 있다 | 못 읽은 코드가 통과 | Ruff 의 문법 확인 결과를 함께 본다 |
| 느린 파일은 `errors` 에 `Timeout`(level `warn`)만 남기고 종료 코드 0, `scanned` 에도 있다 | 일부러 느리게 만들어 우회 | 그 파일을 `PARSE_ERROR` 로 |
| 규칙이 없는 언어, 확장자 없는 스크립트는 `scanned` 에 없다. 경고도 없다 | 조용히 통과 | 폴더의 실제 파일과 대조 |
| UTF-16 Python 은 `scanned` 에 들어가지만 탐지가 안 된다 | 우회 | Ruff 가 `E902` 를 준다. `PARSE_ERROR` 로 |
| `errors[].type` 은 문자열일 때도 있고 `["PartialParsing", [...]]` 배열일 때도 있다 | 변환 중 예외 | 배열이면 첫 값을 쓴다 |
| `check_id` 앞에 규칙 폴더 경로가 붙는다(`rules.semgrep.commissar...`) | 규칙 이름이 설치 위치에 따라 바뀐다 | 아는 규칙 이름과 같거나 `"." + 이름` 으로 끝나는 것으로 되돌린다 |
| `--validate` 는 인터넷이 필요하다 | 스캐너에서 못 쓴다 | 쓰지 않는다 |
| Ruff 는 푸시된 `ruff.toml` 과 `# noqa` 를 따른다 | 설정 파일로 우회 | `--isolated --ignore-noqa` |
| Ruff 는 폴더를 주면 `node_modules`, `.venv`, `dist` 를 건너뛴다. 파일을 직접 주면 검사한다 | 그 폴더에 숨겨 우회 | 파일 경로를 `--` 뒤에 직접 준다 |
| Ruff 는 문법 오류 하나에 여러 건을 준다 | 탐지가 불어난다 | 파일당 1건으로 줄인다 |

참고: 위 옵션으로 파일 30개 폴더를 검사하는 데 약 2초 걸렸다.

## 4. 확정한 설계

### 4.1 도구 명령

```
semgrep scan --config <규칙 폴더> --json --metrics=off --disable-version-check
  --x-ignore-semgrepignore-files --disable-nosem --no-git-ignore
  --max-target-bytes 0 --timeout 5 --timeout-threshold 3 --jobs 1 <작업 폴더>

ruff check --isolated --no-cache --no-respect-gitignore --ignore-noqa --output-format json --exit-zero
  --select E9,F401,F811,F841,PERF102,PERF401,C416 -- <파일 절대 경로들>
```

- 실행은 반드시 `core.scanner.engine.run_tool` 로 한다. `subprocess` 를 직접 쓰지 않는다. `cwd` 는 작업 폴더가 아니라 임시 폴더(`tempfile.gettempdir()`)로 준다.
- 출력 상한은 도구마다 16MiB. Ruff 를 먼저, Semgrep 을 나중에 돌린다. 둘 다 `job.deadline` 을 쓴다.
- Ruff 대상은 확장자가 `.py`, `.pyi`(대소문자 무시)인 파일이다. 하나도 없으면 실행하지 않고 `COMPLETED`, 0건으로 보고한다.
- Semgrep 은 `/src` 같은 고정 경로를 가정하지 않는다. 결과의 절대 경로를 작업 폴더 기준 상대 경로(`/` 구분)로 바꾸고, 폴더 밖 경로가 나오면 도구 실패로 처리한다.

### 4.2 시작 자체 점검 (Engine.__init__)

규칙이 깨진 채 "정상"으로 도는 일을 막는 장치다. 통과하지 못하면 예외를 던져 **스캐너가 시작하지 않는다.**

1. 규칙 폴더의 `*.yaml` 에서 `- id: <이름>` 줄을 정규식으로 읽어 규칙 이름을 모은다(YAML 패키지를 추가하지 않는다). 0개이거나 이름이 겹치면 실패.
2. 4.1절 Semgrep 명령을 **규칙 폴더 자체에** 돌린다. 견본이 그 안에 있다.
3. **모든 규칙이 자기 견본에서 한 번 이상 걸려야 한다.** 하나라도 안 걸리면 실패.
4. `ruff --version` 과 Semgrep JSON 의 `version` 을 읽어 두고 `ToolRun.version` 에 쓴다.
5. 시간 제한은 전체 60초.

예외 문장에는 어떤 규칙이 문제인지 규칙 이름만 넣는다.

### 4.3 파일을 어디에 넣나

작업 폴더의 모든 일반 파일을 직접 훑는다(`smoke_engine.py` 의 `_list_files` 와 같은 원칙: 심볼릭 링크를 따라가지 않고, 못 읽는 폴더가 있으면 예외). 각 파일은 아래 순서로 **처음 맞는 한 곳**에 넣는다.

| 순서 | 조건 | 넣을 곳 |
|---|---|---|
| 1 | Ruff 가 문법 오류(`invalid-syntax`)나 읽기 오류(`E902`)를 줌 | `PARSE_ERROR` |
| 2 | Semgrep `errors` 에 그 파일이 있음(`PartialParsing`, `Timeout`, `OutOfMemory`, `Syntax error` 등) | `PARSE_ERROR` |
| 3 | Semgrep `scanned` 에 있음 | `analyzed` |
| 4 | 내용이 `#!` 로 시작함 | `UNSUPPORTED_LANGUAGE` |
| 5 | 확장자나 이름이 "코드 아님" 목록에 있음 | `NOT_CODE` |
| 6 | 앞 8KiB 에 NUL 바이트가 있음 | `BINARY` |
| 7 | 나머지 전부 | `UNSUPPORTED_LANGUAGE` |

"코드 아님" 목록(대소문자 무시): `.md .rst .txt .csv .png .jpg .jpeg .gif .ico .webp .pdf .json .yaml .yml .toml .ini .cfg .lock`, 이름 `LICENSE .gitignore .gitattributes .editorconfig .dockerignore`.

`.svg` 와 `.html` 은 스크립트가 들어갈 수 있어 목록에 넣지 않는다. 지금은 규칙이 Python 뿐이라 `.js`, `.java` 도 `UNSUPPORTED_LANGUAGE` 로 나온다. **이게 맞다.** 규칙 파일을 추가하면 Semgrep 이 `scanned` 에 넣어 주므로 코드를 고치지 않아도 `analyzed` 로 바뀐다. 언어 이름을 코드에 적지 않는다.

### 4.4 탐지로 바꾸기

| 근거 | tool | rule_id | category / severity | 건수 |
|---|---|---|---|---|
| Semgrep 탐지 | `semgrep` | 규칙 이름 | 규칙의 `metadata.commissar` 값 | 탐지마다 |
| Python 문법 오류 | `ruff` | `commissar.syntax.python` | CONFIG / MEDIUM | 파일당 1 |
| Python 읽기 오류(`E902`) | `ruff` | `commissar.unreadable.python` | CONFIG / MEDIUM | 파일당 1 |
| 1번이 아닌 `PARSE_ERROR` | `semgrep` | `commissar.not-analyzed.parse-error` | CONFIG / MEDIUM | 파일당 1 |
| `UNSUPPORTED_LANGUAGE` | `semgrep` | `commissar.not-analyzed.unsupported` | CONFIG / MEDIUM | **확장자마다 1**(첫 파일 경로, 설명에 개수) |
| 그 밖의 Ruff 규칙 | `ruff` | `ruff.<코드>` | SAST / INFO | 합계 50건까지 |

- `NOT_CODE` 와 `BINARY` 는 탐지로 만들지 않는다(실행 파일은 stage1 이 맡는다).
- `metadata.commissar` 의 `category`, `severity`, `title` 이 없거나 형식에 안 맞으면 도구 실패로 처리한다. Semgrep 자체 심각도로 대신하지 않는다.
- **제목과 설명은 규칙 메시지와 우리가 쓴 고정 문구만 쓴다.** Semgrep 의 `extra.lines`, Ruff 의 `message` 에는 코드가 섞이므로 응답에 넣지 않는다. Ruff 권고 문구는 코드별 고정 표로 만든다.
- 500건을 넘으면 심각도가 낮은 것부터 버리고 `truncated=True`. 정렬은 심각도 → 경로 → 줄 → 규칙 이름으로 고정해 같은 코드면 같은 결과가 나오게 한다.
- `findings_count` 는 실제로 담은 건수와 같게 한다.

### 4.5 도구 실패

| 상황 | status | error_code |
|---|---|---|
| `run_tool` 이 시간 초과 | `TIMEOUT` | `P1_TOOL_TIMEOUT` |
| 출력 상한 초과 | `FAILED` | `P1_TOOL_OUTPUT_LIMIT` |
| `ToolError`(실행 못 함) | `FAILED` | `P1_TOOL_LAUNCH_ERROR` |
| 종료 코드가 0 이 아님 | `FAILED` | `P1_TOOL_EXIT_ERROR` |
| JSON 이 아니거나 형식이 다름, 모르는 규칙 이름, 폴더 밖 경로 | `FAILED` | `P1_TOOL_BAD_OUTPUT` |
| Semgrep `errors` 에 파일 경로가 없거나 level 이 `error` 인 항목 | `FAILED` | `P1_TOOL_REPORTED_ERROR` |

- 도구 하나가 실패해도 나머지 하나는 돌리고 응답은 정상으로 만든다. 실패한 도구의 탐지는 넣지 않는다.
- 실패한 도구 때문에 분류할 수 없는 파일은 `PARSE_ERROR` 로 넣되, 파일마다 탐지를 만들지는 않는다(도구 실패 하나로 이미 막힌다).
- stage1 은 아직 없다. 두 필수 도구를 `FAILED` / `P1_NOT_IMPLEMENTED` 로, 모든 파일을 `PARSE_ERROR` 로 돌려준다. **`COMPLETED` 로 흉내 내지 않는다.** 그래서 stage1 이 들어오기 전에는 서버에 배포하지 않는다.
- 로그에는 도구 이름, 상태, 코드만 남긴다. 경로, 인자, 출력, 예외 문장은 남기지 않는다.

## 5. 시험 (`tests/test_p1_engine.py`)

**가. 도구 없이 도는 시험** (`run_tool` 을 가짜로 바꿔 JSON 을 넣는다. CI 와 모든 PC 에서 돈다)
1. Semgrep 탐지 변환: 규칙 이름 복원, 분류·심각도, 상대 경로, 줄 번호
2. 응답 전체를 JSON 으로 바꿨을 때 `extra.lines` 와 Ruff `message` 에 넣은 표식이 **나오지 않는다**
3. 4.3절 표의 일곱 줄, 그리고 모든 파일이 정확히 한 곳에 들어간다
4. 4.5절 표의 여섯 가지, 한 도구가 실패해도 다른 도구 결과는 남는다
5. `errors[].type` 이 문자열일 때와 배열일 때
6. 500건 초과, Ruff 권고 50건 제한, 같은 입력이면 같은 순서
7. 자체 점검: 규칙 0개, 이름 중복, **안 걸리는 규칙이 하나 있음** → 시작 실패
8. stage1 은 두 도구 모두 `P1_NOT_IMPLEMENTED`
9. 만든 결과가 `ScanResponse` 검증을 통과한다

**나. 실제 도구로 도는 시험** (`shutil.which` 로 둘 다 있을 때만. 없으면 skip 하고 이유를 적는다)
1. 규칙 폴더의 견본에서 S1 이 정확히 3건
2. 아래 이름으로 같은 시한폭탄 코드를 넣으면 **모두 걸린다**: `tests/t.py`, `node_modules/a/n.py`, `.venv/v.py`, `build/b.py`, `한글 이름.py`, `-dash.py`, `.hidden.py`, 1,000,000 바이트가 넘는 파일, `# nosemgrep` 을 단 파일. 폴더에 `*` 를 적은 `.semgrepignore`, `.gitignore` 와 모든 것을 끄는 `ruff.toml` 을 함께 둔다
3. 문법이 깨진 파일, UTF-16 파일은 `PARSE_ERROR` 이고 CONFIG/MEDIUM 탐지가 있다
4. 확장자 없는 스크립트와 `.js` 는 `UNSUPPORTED_LANGUAGE`
5. 패턴이 깨진 규칙을 섞으면 자체 점검에서 시작 실패

시한폭탄 견본은 `pytest.fail` 정도로만 쓴다. 지우거나 외부로 보내는 코드, 가짜 비밀값은 이 저장소에 넣지 않는다.

## 6. 2/2 이미지

- `modules/p1/requirements-tools.txt`: `semgrep==1.190.0`, `ruff==0.17.8`
- **도구는 서비스와 다른 가상 환경에 설치한다.** Semgrep 이 끌고 오는 패키지가 서비스의 uvicorn·starlette·pydantic 버전을 바꿀 수 있다.
  `python -m venv /opt/tools` → 그 안의 pip 로 설치 → `/opt/tools/bin/semgrep`, `/opt/tools/bin/ruff` 만 `/usr/local/bin/` 에 링크
- 사용자, 읽기 전용, 포트, 실행 명령은 바꾸지 않는다. Semgrep 은 `HOME`(/tmp)에 설정 파일을 만든다.
- CI 에서 5절 "나" 시험이 실제로 돌게 하는 변경은 `.github/` 라서 **제안으로만** 적는다. 사람이 넣는다.

## 7. 지킬 것

- 푸시된 코드를 실행·import·빌드하지 않는다. 읽기만 한다.
- 검사를 못 했으면 숨기지 않는다. 조용히 건너뛰는 `except: pass` 를 쓰지 않는다.
- Python 3.11 에서 돌고, Windows 에서도 "가" 시험이 통과한다(경로 구분자 주의).
- 새 패키지를 서비스 쪽에 추가하지 않는다.
- 계약이나 `core/` 를 바꿔야 할 것 같으면 고치지 말고 제안으로 적는다.
- 파일 끝에 `# END OF <파일명>` 을 넣는다.

## 8. 시작 프롬프트

```text
첨부한 TASK-P1-01-stage2-engine.md 를 끝까지 읽어라. 이번에는 1/2 단계만 한다.
줄 파일: modules/p1/engine.py, tests/test_p1_engine.py

- 첨부한 protocol.py, engine.py 가 실제 코드다. 형식이 문서와 다르면 코드를 따르고 다르다고 말해라.
- 3절 표는 실제로 돌려 확인한 도구 동작이다. 기억과 다르면 표를 따른다.
- 4절은 확정된 설계다. 바꾸고 싶으면 바꾸지 말고 이유를 먼저 말해라.
- 저장소에 직접 쓰지 마라. 채팅에 전체 파일로 줘라. 일부만 주거나 "생략"하지 마라.
- 파일마다 줄 수와 마지막 함수 이름을 말하고, 파일 끝에 # END OF <파일명> 을 넣어라.
- 돌려 보지 않은 시험을 통과했다고 쓰지 마라.

구현 전에 애매한 점이 있으면 5줄 이내로 먼저 말하고, 없으면 바로 코드를 줘라.
```

<!-- END OF TASK-P1-01-stage2-engine.md -->
