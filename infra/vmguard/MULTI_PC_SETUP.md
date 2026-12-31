# 다른 Windows PC에서 VMGuard와 Discord 연결하기

## 구성

각 Windows PC에서 VMware Workstation, VMGuard 백업 프로그램, Discord 봇을 실행합니다. 해당 PC가 제어하는 Ubuntu VM에는 감지 에이전트를 설치합니다. 운영자는 어느 PC나 휴대전화에서든 같은 Discord 서버의 지정 채널을 열어 자신이 맡은 VM의 복원을 승인할 수 있습니다.

Windows 호스트의 봇은 Discord에 외부 연결을 시작합니다. VMGuard 전용 공개 IP, 포트 포워딩, 인바운드 HTTP 서버는 필요하지 않습니다. 다른 Windows PC에서 별도 VM을 보호하려면 그 PC에서 자체 VMware 경로와 VM 경로를 설정합니다. 동일한 VM의 VMware 디스크를 여러 PC에서 동시에 열지 않습니다.

| 항목 | 설정 단위 |
| --- | --- |
| Windows VMGuard 폴더와 상태 폴더 | 보호 대상 VM마다 하나 |
| Discord 봇 앱과 토큰 | 동시에 실행하는 VMGuard 봇마다 하나 |
| Discord 알림 채널 | 보호 대상 VM마다 하나, 여러 채널을 같은 Discord 서버에 두어도 됨 |
| Google Authenticator 등록 키 | 관리자와 VMGuard 봇의 조합마다 발급 |
| 스냅샷 | VM의 VMware 호스트에 저장, 10분마다 교체, 정상 교체 후 최신 1개 보관 |

## 1. 새 Windows 호스트와 Ubuntu VM 준비

1. 새 Windows PC에 VMware Workstation과 Python 3.11 이상을 설치합니다.
2. Windows와 Ubuntu 양쪽에 `infra/vmguard`의 변경 사항이 포함된 소스 사본을 준비합니다. 소스가 작업 브랜치에만 있다면 이 작업 사본을 복사합니다. 로컬 비밀 파일과 `data` 폴더는 복사 대상에서 제외합니다.
3. Ubuntu VM에서 소스 폴더를 열고 다음을 실행합니다.

```bash
sudo bash infra/vmguard/guest/install.sh
systemctl is-active vmguard-agent
```

4. Windows에서 `infra\vmguard\setup.bat`을 실행하고 **해당 PC의 보호 대상 VM**을 선택합니다. 생성된 `config.json`에서 `"discord_approval": true`를 확인합니다.
5. 같은 폴더의 PowerShell에서 Discord 의존성을 설치합니다.

```powershell
python -m pip install -r requirements-discord.txt
```

## 2. VM별 Discord 채널과 봇 구성

1. 관리자만 접근하는 Discord 서버 또는 테스트 서버에 VM별 비공개 텍스트 채널을 만듭니다. 채널 권한에서 운영 담당자와 해당 봇을 허용합니다.
2. [Discord Developer Portal](https://discord.com/developers/applications)에서 **New Application**을 클릭합니다. 이름으로 담당 VM을 구분할 수 있게 합니다.
3. 앱의 **Bot** 메뉴에서 토큰을 발급하고 새 Windows 호스트에서만 사용할 수 있게 보관합니다.
4. **Installation**의 **Guild Install**에 `bot` 범위와 **View Channel**, **Send Messages** 권한을 설정합니다. 설치 링크를 사용해 해당 Discord 서버에 봇을 추가합니다. 채널별 접근 권한도 다시 확인합니다. 이 구현은 슬래시 명령이나 메시지 본문 접근 권한 없이 알림 버튼과 OTP 모달을 사용합니다.
5. Discord 사용자 설정의 **고급 → 개발자 모드**를 켭니다. 서버, 채널, 복원을 승인할 사용자를 각각 우클릭해 ID를 복사합니다.

Discord Portal의 화면 구성은 공식 가이드를 참고하세요. [Discord 앱과 봇 설치](https://docs.discord.com/developers/quick-start/getting-started)

## 3. 이 호스트의 Google Authenticator 키 등록

Windows PowerShell에서 관리자마다 다음 명령을 한 번씩 실행합니다. 출력은 개인 터미널에서만 확인합니다.

```powershell
python -c "import pyotp; print(pyotp.random_base32())"
```

관리자 휴대전화의 Google Authenticator에서 **설정 키 입력 → 시간 기준**을 선택해 등록합니다. 항목 이름에 VM과 관리자를 구분할 수 있는 이름을 붙입니다. Windows와 휴대전화는 시간 자동 동기화를 사용합니다.

해당 호스트의 `infra/vmguard/discord-secret.json`에 실제 값으로 저장하고 Windows 파일 권한으로 실행 계정의 접근을 제한합니다.

```json
{
  "token": "<이 VMGuard 봇 토큰>",
  "guild_id": "<Discord 서버 ID>",
  "channel_id": "<이 VM의 Discord 채널 ID>",
  "admin_totp": {
    "<승인 관리자 Discord 사용자 ID>": "<이 관리자에게 배정한 Base32 등록 키>"
  }
}
```

토큰과 등록 키는 Git, Discord 채팅, 공용 드라이브에 올리지 않습니다. 6자리 코드는 봇이 연 승인창에만 입력합니다.

## 4. 실행과 실제 연결 시험

Windows에서 같은 폴더의 두 PowerShell 창을 열고 각 명령을 별도로 실행합니다. Ubuntu VM은 켜져 있어야 합니다.

```powershell
python vmguard.py run
```

```powershell
python discord_recovery.py
```

1. `python vmguard.py status`에서 관리 스냅샷이 생겼는지 확인합니다. 기본 안전 여유가 30초이므로 최초 시험에서는 테스트 파일을 수정하기 전에 스냅샷 생성 완료 후 30초 이상 기다립니다.
2. 복구 테스트용 Ubuntu VM의 터미널에서 미끼 파일 하나를 수정합니다. 먼저 VM에 보존해야 할 작업을 저장하고 테스트 범위를 확인합니다.

```bash
test_file=$(find "$HOME/000_DO_NOT_TOUCH_vmguard" -maxdepth 1 -type f -print -quit)
if [ -n "$test_file" ]; then
  printf '\nVMGuard live test\n' >> "$test_file"
fi
```

3. 해당 채널의 **VMGuard 보안 이슈** 알림에서 대상 스냅샷을 확인합니다. 승인 전에는 VM이 되돌아가지 않는지 확인합니다.
4. **복원 승인**을 누르고 휴대전화에 나온 코드를 직접 입력합니다. 성공 메시지를 확인하고, VM이 다시 실행 중이며 시험 문구가 파일에서 사라졌는지 확인합니다.
5. 백업과 복원 기록은 `data/vmguard.log`, Discord 연결 및 승인 기록은 `data/discord-recovery.log`에서 확인합니다.

Windows 로그온 시 백업을 자동으로 시작하려면 `setup.bat`의 자동 시작 옵션을 사용합니다. Discord 봇도 자동 시작하려면 Windows 작업 스케줄러에 같은 사용자 계정으로 별도 로그온 작업을 만들고, 프로그램에 해당 PC의 `python.exe`, 인수에 `discord_recovery.py`의 전체 경로, 시작 위치에 `infra\vmguard`의 전체 경로를 지정합니다.

## 연결 문제가 있을 때

- Discord 알림이 오지 않으면 봇 로그에서 로그인 오류를 확인하고 서버·채널 ID, 채널 보기와 메시지 보내기 권한을 확인합니다.
- 보안 이슈 대신 경고만 오는 경우 Ubuntu 에이전트 규칙이 `warn`인지 확인합니다. 복원 버튼은 `restore` 단계의 사건에서 이전 백업 후보를 찾았을 때 나타납니다.
- OTP가 거절되면 해당 호스트 전용 Authenticator 항목과 시간을 확인합니다. 이미 쓴 코드는 다음 코드로 바뀐 뒤 다시 입력합니다.
- 다른 PC로 옮길 때 기존 호스트의 두 프로세스를 먼저 종료하고 새 호스트에서 VM과 설정을 다시 확인합니다. 스냅샷은 VM과 같은 저장소에 있으므로 일반 백업과 동일하게 복사·복구된다고 가정하지 않습니다.
