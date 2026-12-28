#!/bin/sh
# 커밋사르 게이트 (PART 3A). Gitea 레포 hooks/pre-receive.d/commissar 로 설치, root:git 755. 수정 금지
exec /usr/bin/python3 /opt/commissar-gate/gate_cli.py
