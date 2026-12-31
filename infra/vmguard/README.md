# VMGuard

Windows의 VMware Workstation에서 Ubuntu VM 하나를 보호합니다. Windows 호스트에서 두 프로그램을 실행합니다.

| 프로그램 | 역할 |
| --- | --- |
| `vmguard.py run` | Ubuntu 감지 에이전트의 경보를 읽고, 10분마다 VMware 스냅샷을 만들고, 성공한 최신 백업 1개를 보관합니다. |
| `discord_recovery.py` | 지정한 Discord 채널에 보안 경고를 보내고, 등록된 관리자가 Google Authenticator OTP로 승인하면 해당 스냅샷으로 복원합니다. |

## 설치

Windows 호스트에 VMware Workstation, Python 3.11 이상, 보호할 Ubuntu VM이 필요합니다. 두 Windows 프로그램을 같은 호스트 계정으로 실행합니다.

### 1. Ubuntu 감지 에이전트

Ubuntu VM 안에서 저장소를 내려받은 다음 실행합니다.

```bash
sudo bash infra/vmguard/guest/install.sh
systemctl status vmguard-agent
```

ClamAV 감지도 사용하려면 설치 명령에 `--with-clamav`를 추가합니다. 게스트의 `/etc/vmguard/agent.json`에서 감지 규칙을 조정할 수 있습니다. `restore` 단계의 경보는 복원 검토 요청을 만들고, `warn` 단계의 경보는 Discord에 알림을 보냅니다.

### 2. Windows 백업 프로그램

Windows에서 `infra/vmguard`를 열고 `setup.bat`을 실행합니다. 보호할 Ubuntu VM을 고르면 `config.json`이 생성됩니다. 이미 설정 파일이 있다면 같은 VM을 지정한 상태에서 `"discord_approval": true`인지 확인합니다. 이 모드의 백업 주기는 600초이고 보관 수는 1개입니다.

자동 시작을 등록하지 않았다면 PowerShell 창에서 실행합니다.

```powershell
python vmguard.py run
```

### 3. Windows Discord 봇

Discord Developer Portal에서 봇을 만들고 해당 서버에 설치합니다. 관리자만 볼 수 있는 텍스트 채널에서 봇에 **채널 보기**와 **메시지 보내기** 권한을 부여합니다. Discord의 개발자 모드를 켜면 서버, 채널, 관리자 사용자 ID를 복사할 수 있습니다.

같은 `infra/vmguard` 폴더의 두 번째 PowerShell 창에서 의존성을 설치합니다.

```powershell
python -m pip install -r requirements-discord.txt
```

각 관리자에게 VMGuard 전용 키를 하나씩 발급합니다. 아래 명령은 개인 Windows 터미널에서 실행합니다. 각 관리자 기기의 Google Authenticator에서 **설정 키 입력 → 시간 기준**을 선택하고 키를 등록합니다.

```powershell
python -c "import pyotp; print(pyotp.random_base32())"
```

Windows 호스트에 `discord-secret.json`을 만들고 호스트 실행 계정만 읽을 수 있게 권한을 설정합니다. 아래 자리 표시자를 발급받은 값으로 교체합니다. `admin_totp`에 관리자 사용자 ID와 각자의 키를 추가할 수 있습니다.

```json
{
  "token": "<Discord 봇 토큰>",
  "guild_id": "<Discord 서버 ID>",
  "channel_id": "<Discord 채널 ID>",
  "admin_totp": {
    "<관리자 Discord 사용자 ID>": "<해당 관리자의 32자리 Base32 등록 키>"
  }
}
```

기존 Discord 계정 로그인용 OTP와 별도로 VMGuard 항목을 등록합니다. Discord는 제출한 코드를 상호작용 데이터로 봇에 전달합니다. OTP는 Discord 채팅에 입력하면 안 됩니다. Python 프로그램은 코드를 저장하거나 알림에 넣지 않습니다. Windows와 휴대전화의 시간을 자동 동기화합니다.

```powershell
python discord_recovery.py
```

두 프로그램이 같은 `config.json`과 상태 폴더를 사용합니다. 설치한 폴더 외부의 파일을 쓰는 경우 두 프로그램에 같은 `--config` 경로를 전달하고, 봇의 비밀 설정은 `--discord-config`로 지정할 수 있습니다.

## 복원 과정

1. **VMGuard 보안 이슈** 메시지에서 사건 ID와 복원 후보를 확인합니다. VMGuard는 침입 시작 추정 시각보다 앞선 관리 스냅샷을 선택하고, 검토 중에는 백업 교체를 보류합니다.
2. 등록된 관리자 한 명이 **복원 승인**을 누르고 Google Authenticator의 6자리 코드를 제출합니다. 승인 결과는 해당 관리자에게만 표시됩니다.
3. 봇은 서버, 채널, 사용자, 사건 및 백업을 다시 확인한 뒤 VM을 정지하고 해당 지점으로 되돌려 시작합니다. 사용한 코드는 같은 시간 구간에 다시 사용할 수 없습니다. 관리자별로 5분 동안 5회까지 검증을 시도할 수 있습니다.
4. 후보가 없거나 복원이 중단된 경우 Windows에서 `python vmguard.py status`, `data/vmguard.log`, `data/discord-recovery.log`를 확인합니다. 복원 중단 후에는 호스트에서 VM 상태를 확인하고 필요한 수동 조치를 한 뒤 `python vmguard.py unlock`으로 사건 보류를 해제합니다.

새 스냅샷이 성공한 뒤에 이전 스냅샷을 교체합니다. 생성이 실패하면 이전 스냅샷을 유지합니다. VMware에서 직접 만든 스냅샷과 VMGuard 관리 스냅샷 이름은 구분하고 `VMGuard-`로 시작하는 날짜 형식 이름은 프로그램용으로 예약합니다. VM이 꺼졌거나 기존 감지 에이전트의 응답이 끊겼을 때 백업 주기가 밀릴 수 있습니다.

VMware 스냅샷은 VM 디스크와 저장 공간을 공유합니다. 복원하면 해당 지점 이후의 VM 변경 사항이 사라집니다. 경보 분류는 기존 Ubuntu 감지 에이전트의 신호를 사용합니다.

## 호스트 명령과 테스트

| 명령 | 설명 |
| --- | --- |
| `python vmguard.py status` | VM 상태, 사건, 복원 후보와 백업 목록 |
| `python vmguard.py backup` | 지금 백업. 사건 검토 중에는 보류 |
| `python vmguard.py restore [이름]` | Windows 호스트에서 확인 후 수동 복원 |
| `python vmguard.py unlock` | 호스트 관리자가 사건 검토를 종료하고 백업 재개 |
| `python -m unittest discover -s tests` | Windows에서 Discord 의존성 설치 후 가짜 VMware로 검증 |
