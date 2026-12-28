#!/bin/bash
# 우분투 안에서 실행: sudo bash install.sh [--with-clamav | --uninstall]
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요."; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now vmguard-agent 2>/dev/null || true
    rm -f /etc/systemd/system/vmguard-agent.service
    rm -rf /opt/vmguard /var/lib/vmguard
    systemctl daemon-reload
    echo "제거했습니다. 홈 폴더의 000_DO_NOT_TOUCH_vmguard 폴더는 직접 지우세요."
    exit 0
fi

command -v vmware-rpctool >/dev/null || { apt-get update; apt-get install -y open-vm-tools; }
if [ "${1:-}" = "--with-clamav" ]; then
    apt-get update
    apt-get install -y clamav-daemon clamdscan
    systemctl enable --now clamav-freshclam clamav-daemon || true
fi

install -d -m 755 /opt/vmguard /etc/vmguard
install -m 755 vmguard_agent.py /opt/vmguard/vmguard_agent.py
[ -f /etc/vmguard/agent.json ] || echo '{}' > /etc/vmguard/agent.json

cat > /etc/systemd/system/vmguard-agent.service <<'EOF'
[Unit]
Description=VMGuard intrusion detection agent
After=network.target

[Service]
ExecStart=/usr/bin/python3 -u /opt/vmguard/vmguard_agent.py
Restart=always
RestartSec=3
Nice=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable vmguard-agent
systemctl restart vmguard-agent
sleep 3
systemctl --no-pager --lines=5 status vmguard-agent
