"""이 PC의 VMware와 우분투 VM을 찾아 config.json을 만든다. setup.bat이 실행한다.

  python vmguard_setup.py [--vmx 경로] [--vmrun 경로]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import winreg
from pathlib import Path

import vmguard

CONFIG = vmguard.HERE / "config.json"


def read_text(path):
    """VMware 설정 파일은 UTF-8이거나 Windows 기본 코드페이지다."""
    data = Path(path).read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("mbcs", "replace")


def find_vmrun():
    folders = []
    for key in (r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation", r"SOFTWARE\VMware, Inc.\VMware Workstation"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                folders.append(winreg.QueryValueEx(k, "InstallPath")[0])
        except OSError:
            pass
    for env in ("ProgramFiles(x86)", "ProgramFiles"):
        if os.environ.get(env):
            folders.append(os.path.join(os.environ[env], "VMware", "VMware Workstation"))
    for folder in folders:
        exe = Path(folder) / "vmrun.exe"
        if exe.is_file():
            return str(exe)
    return None


def vmx_info(path):
    """vmx에서 필요한 값만 읽는다."""
    values = {}
    for line in read_text(path).splitlines():
        m = re.match(r'\s*([\w.:]+)\s*=\s*"(.*)"', line)
        if m:
            values[m[1].lower()] = m[2]
    memory = values.get("memsize", "")
    return {
        "name": values.get("displayname") or Path(path).stem,
        "guest": values.get("guestos", ""),
        "memory_gb": int(memory) / 1024 if memory.isdigit() else 4,
        "encrypted": "encryption.keysafe" in values,
    }


def find_vms(vmrun, appdata=None, home=None):
    """VMware 목록, 실행 중인 VM, 기본 폴더에서 [(vmx, 정보)]를 찾는다. 우분투가 먼저 온다."""
    paths = []
    inventory = Path(appdata or os.environ.get("APPDATA", "")) / "VMware" / "inventory.vmls"
    if inventory.is_file():
        paths += re.findall(r'^vmlist\d+\.config = "(.+\.vmx)"', read_text(inventory), re.M | re.I)
    if vmrun:
        try:
            paths += [x.strip() for x in vmguard.VMware(vmrun, "")._run("list").splitlines()[1:]]
        except vmguard.VmError:
            pass
    home = Path(home or Path.home())
    for documents in (home / "Documents", home / "OneDrive" / "Documents", home / "OneDrive" / "문서"):
        paths += map(str, (documents / "Virtual Machines").glob("*/*.vmx"))
    found = {}
    for p in paths:
        key = os.path.normcase(os.path.normpath(p))
        if key not in found and os.path.isfile(p):
            found[key] = (os.path.normpath(p), vmx_info(p))
    return sorted(found.values(), key=lambda x: "ubuntu" not in (x[1]["guest"] + x[1]["name"]).lower())


def choose_vm(vms):
    if vms:
        print("\n이 PC에서 찾은 VM:")
        for i, (path, info) in enumerate(vms, 1):
            print(f"  {i}. {info['name']} ({info['guest'] or '종류 모름'})\n     {path}")
        prompt = "보호할 VM의 번호 또는 .vmx 파일 경로 [1]: "
    else:
        print("\nVM을 자동으로 찾지 못했습니다.")
        prompt = "우분투 VM의 .vmx 파일 경로: "
    while True:
        answer = input(prompt).strip().strip('"')
        if not answer and vms:
            return vms[0][0]
        if answer.isdigit() and 1 <= int(answer) <= len(vms):
            return vms[int(answer) - 1][0]
        if answer.lower().endswith(".vmx") and os.path.isfile(answer):
            return os.path.abspath(answer)
        print("올바른 번호나 .vmx 파일 경로를 입력하세요.")


def write_config(path, vmrun, vmx, info):
    """PC마다 다른 값만 바꾸고 사용자가 정한 나머지 설정은 유지한다."""
    cfg = {k: vmguard.DEFAULTS[k] for k in (
        "backup_interval_sec", "max_backups", "discord_approval", "safety_margin_sec",
        "on_agent_silent", "start_mode", "popup")}
    if path.exists():
        cfg.update(json.loads(path.read_text(encoding="utf-8-sig")))
    # 백업마다 VM 메모리만큼 공간을 쓰므로 메모리가 큰 VM은 여유를 더 둔다
    cfg.update(vmrun=vmrun, vmx=vmx, min_free_gb=max(10, round(info["memory_gb"]) + 5))
    path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def register_autostart():
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    result = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                             str(vmguard.HERE / "autostart.ps1"), "-Python", str(pythonw)])
    if result.returncode:
        print("자동 시작을 등록하지 못했습니다. 'python vmguard.py run'으로 직접 실행할 수 있습니다.")


def main():
    ap = argparse.ArgumentParser(description="VMGuard 설치")
    ap.add_argument("--vmx")
    ap.add_argument("--vmrun")
    args = ap.parse_args()
    sys.stdout.reconfigure(errors="replace")

    vmrun = args.vmrun or find_vmrun()
    if not vmrun or not os.path.isfile(vmrun):
        raise SystemExit("VMware Workstation을 찾을 수 없습니다. 설치한 뒤 다시 실행하세요.\n"
                         "다른 위치에 설치했다면: setup.bat --vmrun \"...\\vmrun.exe\"")
    print("VMware:", vmrun)
    vmx = os.path.abspath(args.vmx) if args.vmx else choose_vm(find_vms(vmrun))
    if not os.path.isfile(vmx):
        raise SystemExit(f"VM 파일을 찾을 수 없습니다: {vmx}")
    info = vmx_info(vmx)
    if info["encrypted"]:
        raise SystemExit("암호화된 VM은 지원하지 않습니다. VMware에서 암호화를 해제한 뒤 다시 실행하세요.")
    try:
        vmguard.VMware(vmrun, vmx).snapshots()
    except vmguard.VmError as e:
        raise SystemExit(f"이 VM의 스냅샷을 다룰 수 없습니다. (VMware Player는 스냅샷을 지원하지 않습니다)\n{e}")
    write_config(CONFIG, vmrun, vmx, info)
    print(f"\n설정 완료: {info['name']}\n  {CONFIG}")
    print("우분투 안에도 guest 폴더를 복사해 'sudo bash install.sh'를 실행해야 침입을 감지합니다.")
    if input("\nWindows 로그온 시 자동으로 시작할까요? (y/N) ").strip().lower() == "y":
        register_autostart()
    else:
        print("시작하려면: python vmguard.py run")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        raise SystemExit("\n설치를 취소했습니다.")
