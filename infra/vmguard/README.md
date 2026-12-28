# VMGuard

VMware 우분투를 10분마다 백업(스냅샷, 최대 3개)하고, 침입이 감지되면 그 직전 상태로 되돌립니다.

| 위치 | 파일 | 역할 |
|---|---|---|
| Windows | `vmguard.py`, `config.json` | 백업, 오래된 백업 삭제, 복원 |
| 우분투 | `guest/` | 침입 감지 후 Windows에 알림 |

## 설치 (어느 PC에서나 같습니다)

필요한 것: Windows, VMware Workstation(스냅샷이 없는 VMware Player는 불가), [Python](https://www.python.org/downloads/) 3.8 이상(설치할 때 "Add python.exe to PATH" 선택), Ubuntu 18.04 이상, 암호화하지 않은 VM

PC마다 다른 `config.json`과 `data` 폴더는 저장소에 없으며, 설치할 때 새로 만들어집니다.

### 1. 우분투
VMware의 우분투 터미널에 붙여 넣습니다.

```bash
sudo apt-get update && sudo apt-get install -y git
git clone --depth 1 https://github.com/conclave-inquisition/Aleph-project.git ~/Aleph-project
sudo bash ~/Aleph-project/infra/vmguard/guest/install.sh
```

백신(ClamAV) 검사도 함께 쓰려면 마지막 줄 대신 아래를 실행합니다. 메모리를 1GB 이상 더 씁니다.

```bash
sudo bash ~/Aleph-project/infra/vmguard/guest/install.sh --with-clamav
```

| 할 일 | 우분투 명령어 |
|---|---|
| 동작 확인 | `systemctl status vmguard-agent` |
| 감지 기록 보기 | `sudo journalctl -u vmguard-agent -f` |
| 업데이트 | `git -C ~/Aleph-project pull && sudo bash ~/Aleph-project/infra/vmguard/guest/install.sh` |
| 제거 | `sudo bash ~/Aleph-project/infra/vmguard/guest/install.sh --uninstall` |

우분투 쪽만 설치하면 감지만 하고 백업과 복원은 되지 않습니다. 아래 Windows 설치도 필요합니다.

홈 폴더에 생기는 `000_DO_NOT_TOUCH_vmguard`는 미끼 폴더입니다. **수정하거나 지우면 복원이 실행됩니다.**

### 2. Windows
저장소 페이지에서 **Code → Download ZIP**으로 받아 압축을 풀고 `infra/vmguard` 폴더를 엽니다.
`setup.bat`을 더블클릭합니다. VMware와 VM을 자동으로 찾아 목록을 보여 주면 보호할 우분투를 고르고, 로그온할 때 자동으로 시작할지 정합니다. VM을 옮기거나 바꿨을 때도 다시 실행하면 됩니다.

자동 시작을 쓰지 않으면 이 폴더에서 직접 실행합니다. 창을 닫으면 멈춥니다.

    python vmguard.py run

자동 시작 해제:

    powershell -ExecutionPolicy Bypass -File autostart.ps1 -Remove

PC 한 대에서 VM 하나를 보호합니다. 여러 개를 보호하려면 폴더를 VM마다 따로 두고 각각 `python vmguard.py run`으로 실행하세요(자동 시작은 하나만 등록됩니다).

## 명령

| 명령 | 설명 |
|---|---|
| `python vmguard.py status` | 상태와 백업 목록 |
| `python vmguard.py backup` | 지금 백업 |
| `python vmguard.py restore [이름]` | 수동 복원 (이름을 빼면 최신 백업) |
| `python vmguard.py unlock` | 자동 동작이 멈췄을 때 재개 |

기록은 `data/vmguard.log`에 남습니다.

## 동작 방식

- 백업이 3개면 가장 오래된 것을 지우고 새로 만듭니다. 직접 만든 스냅샷은 건드리지 않습니다.
- VM이 꺼져 있으면 백업하지 않습니다.
- 감지 시각이 아니라 **침입이 시작된 것으로 추정되는 시각 이전**의 가장 최근 백업으로 되돌립니다. 그 이후의 백업은 오염됐을 수 있어 지웁니다.
- 복원 후 5분 안에 또 감지되면 더 오래된 백업을 쓰고, 남은 것이 없으면 VM을 끄고 멈춥니다.
- 에이전트의 응답이 3분간 없으면 새 백업을 보류하고 알림을 띄웁니다. 정상 백업이 밀려나지 않게 하기 위해서입니다. `on_agent_silent`를 `"restore"`로 바꾸면 이때도 복원합니다.

## 감지 항목

되돌리기: 미끼 파일 변경, 대량 암호화, 랜섬노트, ClamAV 탐지, 허용 대역 밖의 SSH 로그인,
여러 번 실패한 뒤 성공한 SSH 로그인, 관리자(UID 0) 계정 추가, `/etc/ld.so.preload` 변경, `/dev/shm`에서 프로그램 실행

기록만: SSH 로그인 실패 반복, 계정/권한/예약작업/SSH 키 파일 변경, `/tmp`에서 프로그램 실행

우분투의 `/etc/vmguard/agent.json`에서 바꿀 수 있습니다. 예를 들어 특정 PC에서만 SSH를 허용하고, 시스템 파일 변경에도 복원하려면:

    {
      "allowed_login_nets": ["127.0.0.0/8", "203.0.113.10/32"],
      "actions": {"system-file": "restore"}
    }

이 설정에서는 프로그램 설치나 암호 변경만으로도 복원될 수 있습니다. 바꾼 뒤 `sudo systemctl restart vmguard-agent`를 실행하세요.
미끼 파일을 다시 만들려면(사용자를 추가했을 때 등):

    sudo systemctl stop vmguard-agent
    sudo python3 /opt/vmguard/vmguard_agent.py --rebaseline
    sudo systemctl start vmguard-agent

## 감지 시험

**마지막 백업 이후의 작업은 사라집니다.** 중요한 작업을 저장해 두고, `status`에 백업이 1개 이상 보일 때 우분투에서 실행하세요.

    echo test >> ~/000_DO_NOT_TOUCH_vmguard/000_photo.jpg

몇 초 안에 VM이 꺼졌다가 백업 시점으로 돌아오면 정상입니다.

## 한계

- 복원하면 백업 이후의 작업(최대 10분, 상황에 따라 그 이상)이 사라집니다.
- 침입 경로(약한 암호, 취약점)는 복원 후에도 남습니다. 복원되면 원인을 로그에서 확인하고 암호 변경과 업데이트를 하세요.
- 백업 3개는 약 30분치입니다. 30분 넘게 들키지 않은 침입은 되돌릴 수 없습니다.
- 모든 악성코드를 감지하지는 못합니다. root 권한을 얻은 공격자는 에이전트를 속일 수 있습니다.
- 스냅샷은 VM과 같은 디스크에 있습니다. Windows가 감염되거나 디스크가 고장 나면 함께 잃으므로 중요한 자료는 외장 디스크 등에 따로 백업하세요.
- 백업하는 동안 우분투가 잠시 멈출 수 있고, 백업마다 VM 메모리 크기만큼의 공간이 더 필요합니다.
