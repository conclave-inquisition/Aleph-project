# 동작 확인용 묶음

| 파일 | 쓰는 곳 | 기대 결과 |
|---|---|---|
| `p1-rule-s1/` | P1 이 레포에 넣을 날짜 시한폭탄 규칙과 짝 시험 | `semgrep --test p1-rule-s1/` 통과 |
| `gate-test/test_normal.py` | gate-test 푸시 | PASS |
| `gate-test/test_date_trigger.py` | gate-test 푸시 | main REVIEW(막힘), 작업 브랜치는 경고 후 통과 |
| `gate-test/make_fake_secret.sh` | gate-test 에서 실행 후 결과 파일 푸시 | BLOCK |

- 뒤의 두 결과는 P1 엔진(Semgrep, Gitleaks)이 붙은 뒤에 나온다.
- `gate-test/` 의 파일은 공개 레포에 넣지 않는다.
