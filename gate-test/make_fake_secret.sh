#!/usr/bin/env bash
# 실행할 때마다 새로 만드는 가짜 값. gate-test 에서만 쓴다. 공개 레포에 결과 파일을 올리지 않는다.
set -euo pipefail
out="${1:-demo_settings.py}"
[ -e "$out" ] && { echo "$out 이 이미 있습니다"; exit 1; }
v="$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 4096 /dev/urandom) | cut -c1-36)"
printf 'GITHUB_TOKEN = "%s%s"\n' "gh""p_" "$v" > "$out"
echo "$out 을 만들었습니다 (값은 가짜)"
