# TASK-3A-03 · Discord Track 2 위반자 멘션 + 차단 이유·고치는 법 (1단계: 규칙 기반)

- 담당(사람): PART 3A (core 팀) · 리뷰: core 팀
- 상태: 착수 가능. 팀원 Discord ID 매핑표가 없어도 코드는 완성할 수 있다(매핑이 없으면 멘션 없이 보낸다).
- 이 문서는 **AI 코딩 에이전트에게 그대로 넘기는 작업 지시서**다. 사람도 같은 문서로 리뷰한다.

---

## 0. 에이전트에게 붙일 시작 프롬프트

```text
너는 이 저장소(Aleph-project, 커밋사르 Commissar)의 PART 3A(Core·CI 연동) 작업을 맡은 코딩 에이전트다.
1) AGENTS.md 를 먼저 읽고 따른다.
2) docs/tasks/TASK-3A-03-track2-mention.md 전체를 읽고, "확정한 설계"와 "수정 허용 범위"만 따른다.
3) 문서와 코드가 다르면 코드를 근거로 하되, 다른 점을 답변에 적는다. 문서에 없는 설계 결정이 필요하면
   구현하지 말고 "결정 필요"에 선택지와 추천을 적는다.
4) 실제 Discord ID·웹훅 주소·키·내부 IP 를 코드·시험·문서에 넣지 않는다. 시험 데이터는 가짜 값만.
```

---

## 1. 배경

- Track 1(완료): BLOCK·ERROR 판정을 Outbox 워커가 Shuffle `Commissar-Alert` 로 보내고, Shuffle 이 Discord `#커밋사르-경보`(팀 공용)에 올린다. 알림 묶음(같은 레포+푸시한 사람+판정+사유 분류, 10분 창) 적용.
- Track 2(이번): **막힌 본인을 멘션**하고, **왜 막혔는지·어떻게 고치는지**를 같이 보낸다.
  - 멘션 대상은 커밋 작성자(위조 가능)가 아니라 **Gitea 에 로그인해서 푸시한 사람** = `audit_events.actor_id`.
  - 설명은 1단계에서 **규칙 기반**: Core 가 이미 `findings.title`·`findings.remediation` 에 써 둔 문장 + 분류별 기본 문구. AI 호출 없음.
  - 2단계(나중): PART 2 AI 모듈이 채우는 `ai_analysis_results.rationale`·`recommended_action` 을 싣는다. 3단계(선택): 문장 다듬기만 AI.

## 2. 범위

- 바꾸는 것: Outbox 워커가 Shuffle 로 보내는 본문에 `targeted` 블록을 붙인다. Shuffle 이 그걸 Track 2 채널로 올린다.
- 바꾸지 않는 것: `contracts/`, `core/app/main.py`, `core/app/bundle.py`, `core/app/prescan.py`, `core/app/interfaces.py`, `core/gate_cli/`, DB 스키마, Wazuh 규칙. **DB 에 새 delivery 행을 만들지 않는다**(Track 1 과 같은 전송 한 건에 같이 실어 보낸다. 재시도·묶음이 그대로 적용된다).

## 3. 확정한 설계

### 3.1 언제 `targeted` 를 붙이나
| 보내는 것 | targeted |
|---|---|
| 개별 이벤트, 판정 BLOCK | 붙인다 (멘션 + 이유 + 고치는 법) |
| 개별 이벤트, 판정 ERROR | 붙이지 않는다 (사용자 잘못이 아님. Track 1 만) |
| 반복 요약(GROUPED, 같은 사람·같은 사유) | 붙인다. "같은 사유로 N번 더 막혔습니다" + 마지막 run 의 이유·고치는 법 |
| 밀린 알림 요약(GROUPED_STALE) | 붙이지 않는다 (오래된 일로 사람을 부르지 않는다) |

### 3.2 Discord ID 매핑표
- 파일: 환경변수 `COMMISSAR_DISCORD_MAP` (기본 `/etc/commissar/discord-map.json`). 없으면 멘션 없이 동작.
- 형식: `{"<gitea 사용자 이름>": "<Discord 사용자 ID>"}`. 이름 비교는 소문자. ID 는 숫자 17~20자리만 허용, 그 외 항목은 무시하고 경고 로그(값은 출력하지 않음).
- 파일 형식 오류·권한 오류여도 워커는 죽지 않는다. 경고 로그 후 멘션 없이 보낸다.
- 파일 수정 시각(mtime)이 바뀌면 다시 읽는다(워커 재시작 불필요).
- 이 파일은 **공개 레포에 넣지 않는다**. 운영 매니저에만 둔다(root:10001 640, 워커 컨테이너에 읽기 전용 마운트).

### 3.3 이유·고치는 법 만들기
- 워커가 `findings` 에서 그 run 의 항목을 최대 3개 읽는다:
  `SELECT category, rule_id, file_path, title, remediation FROM findings WHERE run_id=$1 ORDER BY severity, file_path LIMIT 3`
  (commissar_app 은 findings SELECT 가능. `finding_evidences`·`credential_finding_details` 는 **읽지 않는다** = 시크릿 원문 경로 차단)
- 항목마다: `title` → 이유, `remediation` → 고치는 법. 비어 있으면 분류별 기본 문구:
  | 분류 | 이유(기본) | 고치는 법(기본) |
  |---|---|---|
  | SECRET | 비밀값이 든 파일·값은 저장소에 올릴 수 없습니다 | 커밋에서 빼고(.gitignore), 이미 노출됐다면 키를 폐기·재발급하세요 |
  | TAMPERING | 보안 게이트를 구성하는 파일은 관리자만 바꿀 수 있습니다 | 보안 관리자(CODEOWNERS) 승인을 받아 변경하세요 |
  | 그 외 | 보안 정책 위반으로 차단되었습니다 | 차단 사유를 확인하고 수정한 뒤 다시 푸시하세요. 모르면 보안 관리자에게 문의하세요 |
- 항목이 4개 이상이면 "외 N건". findings 가 없으면 `attributes.reasons` 의 분류로 기본 문구만.

### 3.4 메시지 (워커가 완성된 문자열로 만든다, Shuffle 은 그대로 올리기만)
```
<@123...> 푸시가 차단됐습니다 · 레포 owner/repo · 커밋 abcd1234
1) [SECRET] config/.env
   이유: 민감 파일 커밋 (.env / 키 / 인증서)
   고치는 법: 파일을 커밋에서 제거하고 ...
(같은 사유로 3번 더 막혔습니다)        ← 반복 요약일 때만
```
- 매핑이 없으면 첫 줄은 `dev01 님(Discord 미등록) 푸시가 차단됐습니다 ...`.
- 길이 상한 1800자(Discord 2000자 제한 여유). 넘으면 항목을 줄이고 "외 N건".

### 3.5 Discord 멘션 주입 방지 (보안)
파일 경로·레포 이름·사용자 이름·title·remediation 은 **푸시한 사람이 조작할 수 있는 값**이다(예: 파일 이름을 `@everyone 긴급.txt` 로).
- 위 값들은 넣기 전에 `@` → `@\u200b`(폭 없는 공백), `<` `>` → 전각 `＜` `＞`, 백틱 → `'` 로 바꾸고, 줄바꿈·제어 문자를 공백으로, 필드별 길이 상한(경로 200, title 120, remediation 300).
- 멘션은 워커가 매핑표의 숫자 ID 로만 `<@ID>` 를 만든다.
- 함께 보낼 `allowed_mentions`: `{"parse": [], "users": ["<ID>"]}` (매핑 없으면 `users: []`). Shuffle 은 이 값을 Discord 본문에 그대로 넣는다 → `@everyone`·역할 멘션이 텍스트에 섞여도 울리지 않는다.

### 3.6 Shuffle 로 가는 본문
지금: `{"workflow": ..., "event": {...}}`
추가: `"targeted": {"content": "<완성된 메시지>", "allowed_mentions": {...}, "actor": "<이름>", "mapped": true|false}`
- `targeted` 가 없으면 Shuffle 은 Track 1 만 처리한다(하위 호환).

### 3.7 실패 처리
- findings 조회·매핑표 읽기·메시지 만들기가 실패해도 **Track 1 전송은 그대로** 한다(`targeted` 만 빼고 경고 로그).
- 로그에는 Discord ID·웹훅 주소·파일 내용을 남기지 않는다.

## 4. 수정 허용 범위
- 새로 만들기: `core/app/track2.py`(순수 함수: 매핑 읽기·검증, 이스케이프, 이유 만들기, 메시지 조립), `tests/test_track2.py`
- 수정: `core/app/outbox_worker.py`(targeted 붙이기만. 묶음·재시도 로직은 바꾸지 않는다), `docker-compose.example.yml`(워커에 매핑 파일 읽기 전용 마운트 예시), `.env.example`(`COMMISSAR_DISCORD_MAP`), 이 문서의 진행 기록
- 금지: 2절 "바꾸지 않는 것" 전부, 기존 시험 파일, `.github/`, `AGENTS.md`

## 5. 시험 (DB 없이)
- 매핑: 정상 / 소문자 비교 / 숫자 아닌 ID 무시 / 파일 없음 / JSON 깨짐 / mtime 바뀌면 다시 읽기
- 이스케이프: `@everyone`, `@here`, `<@123>`, `<@&456>`, 백틱, 줄바꿈이 든 경로·title 이 무력화되는지. 멘션은 매핑 ID 하나뿐인지
- 이유: title·remediation 사용 / 비었을 때 분류별 기본 문구 / 4개 이상 "외 N건" / 1800자 상한
- 워커(가짜 conn·가짜 post_shuffle): BLOCK 개별 → targeted 있음, ERROR → 없음, 반복 요약 → 횟수 문구, 밀린 요약 → 없음, findings 조회 실패 → Track 1 은 전송되고 targeted 없음
- 기존 시험 전부 통과

## 6. 완료 조건
- `pytest -q` 전체 통과, 기존 시험 수정 없음
- 매핑표가 없을 때 동작이 지금과 같고 `targeted` 만 추가된다
- 보낸 본문 어디에도 `finding_evidences`·시크릿 원문이 들어갈 경로가 없다

## 7. 운영 반영 (사람이 한다, 코드 병합 뒤)
1. Discord 에 Track 2 채널과 웹훅 만들기(웹훅 주소는 화면에 띄우지 않고 Shuffle 에만)
2. 매니저: `/opt/commissar/discord-map.json` (root:10001 640) → 워커 compose 에 `:/etc/commissar/discord-map.json:ro`
3. Shuffle `Commissar-Alert`: `$exec.targeted` 가 있으면 두 번째 HTTP 노드로 Track 2 웹훅에 `{"content": $exec.targeted.content, "allowed_mentions": $exec.targeted.allowed_mentions}`
4. gate-test 에서 dev01 로 `.env` 푸시 → Track 1 + Track 2(멘션·이유·고치는 법) 확인, `@everyone` 이름 파일로 주입 시험

## 진행 기록
- 2026-12-30 작성(3A). Track 2 는 AI 없이 규칙 기반부터. 팀 합의 필요: Track 2 채널은 교육용(비난용 아님), 팀원 Discord ID 제출.
