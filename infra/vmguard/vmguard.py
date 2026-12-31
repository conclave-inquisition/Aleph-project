"""VMGuard 호스트 프로그램 (Windows + VMware Workstation).

- 실행 중인 VM의 스냅샷을 주기적으로 만들고 최대 N개만 유지한다.
- 우분투 안의 에이전트가 침입을 알리면 복원 후보를 기록하고 관리자 승인을 기다린다.

에이전트와는 VMware guestinfo 변수로 통신하므로 네트워크나 우분투 암호가 필요 없다.

사용법: python vmguard.py {run|status|backup|restore|unlock}
"""
import argparse
import base64
import contextlib
import ctypes
import datetime as dt
import json
import logging
import logging.handlers
import math
import msvcrt
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATUS_VAR = "vmguard.status"  # 게스트에서는 guestinfo.vmguard.status
log = logging.getLogger("vmguard")
RULE_LABELS = {
    "canary": "미끼 파일 변경",
    "mass-encryption": "대량 암호화 징후",
    "ransom-note": "랜섬노트 감지",
    "malware": "악성코드 탐지",
    "foreign-login": "허용 대역 밖 SSH 로그인",
    "bruteforce-login": "실패 반복 후 SSH 로그인 성공",
    "root-account": "UID 0 계정 추가",
    "preload-rootkit": "ld.so.preload 변경",
    "shm-process": "공유 메모리 경로에서 프로세스 실행",
    "bruteforce": "SSH 로그인 실패 반복",
    "system-file": "시스템 파일 변경",
    "tmp-process": "임시 경로에서 프로세스 실행",
    "scan-limit": "파일 감시 한도 초과",
    "clamav-down": "ClamAV 연결 실패",
    "agent-silent": "게스트 감지 에이전트 응답 없음",
}

DEFAULTS = {
    "vmrun": r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    "vmx": "",
    "data_dir": "data",
    "snapshot_prefix": "VMGuard-",
    "backup_interval_sec": 600,
    "max_backups": 1,
    "discord_approval": True,
    "poll_sec": 3,
    "safety_margin_sec": 30,
    "relapse_window_sec": 300,
    "agent_silent_sec": 180,
    "on_agent_silent": "hold",
    "min_free_gb": 10,
    "start_mode": "gui",
    "popup": True,
}


class VmError(RuntimeError):
    pass


def load_config(path):
    path = Path(path)
    if not path.is_file():
        raise SystemExit("설정이 없습니다. 먼저 setup.bat을 실행하세요.")
    cfg = dict(DEFAULTS)
    user = json.loads(path.read_text(encoding="utf-8-sig"))
    unknown = set(user) - set(DEFAULTS)
    if unknown:
        raise SystemExit(f"config.json에 알 수 없는 항목이 있습니다: {', '.join(sorted(unknown))}")
    cfg.update(user)
    if type(cfg["discord_approval"]) is not bool:
        raise SystemExit("discord_approval에는 true 또는 false를 지정하세요.")
    if cfg["discord_approval"]:
        cfg.update(backup_interval_sec=600, max_backups=1)
    if cfg["max_backups"] < 1 or cfg["backup_interval_sec"] < 60:
        raise SystemExit("max_backups는 1 이상, backup_interval_sec는 60 이상이어야 합니다.")
    if cfg["on_agent_silent"] not in ("hold", "restore"):
        raise SystemExit("on_agent_silent는 hold 또는 restore여야 합니다.")
    for key in ("vmrun", "vmx"):
        if not Path(cfg[key]).is_file():
            raise SystemExit(f"{key} 파일을 찾을 수 없습니다: {cfg[key]}\nsetup.bat을 다시 실행하세요.")
    cfg["data_dir"] = str((path.resolve().parent / cfg["data_dir"]).resolve())
    return cfg


class VMware:
    """vmrun.exe 래퍼."""

    def __init__(self, vmrun, vmx, start_mode="gui"):
        self.vmrun, self.vmx, self.start_mode = vmrun, vmx, start_mode

    def _run(self, *args, timeout=60):
        try:
            p = subprocess.run(
                [self.vmrun, "-T", "ws", *args], capture_output=True, timeout=timeout,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        except subprocess.TimeoutExpired:
            raise VmError(f"vmrun {args[0]} 시간 초과 ({timeout}초)") from None
        out = p.stdout.decode("mbcs", "replace").strip()
        if p.returncode != 0:
            raise VmError(f"vmrun {args[0]} 실패: {out or p.returncode}")
        return out

    def is_running(self):
        want = os.path.normcase(os.path.normpath(self.vmx))
        lines = self._run("list").splitlines()[1:]
        return any(os.path.normcase(os.path.normpath(x.strip())) == want for x in lines if x.strip())

    def snapshots(self):
        return [x.strip() for x in self._run("listSnapshots", self.vmx).splitlines()[1:] if x.strip()]

    def snapshot(self, name):
        self._run("snapshot", self.vmx, name, timeout=900)

    def delete(self, name):
        self._run("deleteSnapshot", self.vmx, name, timeout=1800)

    def revert(self, name):
        self._run("revertToSnapshot", self.vmx, name, timeout=600)

    def start(self):
        self._run("start", self.vmx, self.start_mode, timeout=300)

    def stop_hard(self):
        self._run("stop", self.vmx, "hard", timeout=120)

    def read_status(self):
        return self._run("readVariable", self.vmx, "guestVar", STATUS_VAR, timeout=30)


class Guard:
    def __init__(self, cfg, vm=None, clock=time.time, notify=None):
        self.cfg = cfg
        self.vm = vm or VMware(cfg["vmrun"], cfg["vmx"], cfg["start_mode"])
        self.now = clock
        self.notify = notify or self._popup
        self.data = Path(cfg["data_dir"])
        self.data.mkdir(parents=True, exist_ok=True)
        self.state_path = self.data / "state.json"
        self.state = {}
        self.load_state()
        self.retry_at = 0
        self.seen_warnings = set()
        self.last_tick = None
        self.reset_agent()

    # ---- 상태 저장 ----
    def load_state(self):
        vmx = os.path.normcase(os.path.normpath(self.cfg["vmx"]))
        base = {"vmx": vmx, "last_backup": 0, "created": {}, "agent_seen": False,
                "last_restore": None, "pending": None, "locked": None,
                "incident": None, "discord_warnings": [], "otp_steps": {},
                "otp_attempts": {}, "rotation_pending": False}
        if self.state_path.exists():
            saved = json.loads(self.state_path.read_text(encoding="utf-8"))
            if saved.get("vmx") == vmx:  # 다른 PC나 다른 VM의 기록은 쓰지 않는다
                base.update(saved)
        self.state = base

    def save_state(self):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _popup(self, text):
        if self.cfg["popup"]:
            # 0x1030 = 경고 아이콘 + 항상 위
            threading.Thread(target=ctypes.windll.user32.MessageBoxW,
                             args=(None, text, "VMGuard", 0x1030), daemon=True).start()

    # ---- 에이전트 상태 ----
    def reset_agent(self):
        self.raw = None          # 마지막으로 읽은 원본 값
        self.live = False        # 값이 실제로 갱신되는 것을 확인했는가
        self.changed_at = None   # 마지막 갱신(또는 관찰 시작) 시각
        self.silent_reported = False

    def poll_agent(self):
        """살아 있는 에이전트의 상태를 반환한다. 복원 전에 남은 옛 값은 무시한다."""
        try:
            raw = self.vm.read_status()
        except VmError as e:
            log.debug("상태 읽기 실패: %s", e)
            raw = self.raw
        now = self.now()
        if self.changed_at is None:
            self.raw, self.changed_at = raw, now
            return None
        if raw == self.raw:
            return None
        self.raw = raw
        try:
            status = json.loads(base64.b64decode(raw, validate=True))
            if not isinstance(status, dict):
                raise ValueError("형식 오류")
        except ValueError:
            log.warning("에이전트 상태를 해석할 수 없습니다.")
            return None
        self.changed_at = now
        if not self.live:
            self.live, self.silent_reported = True, False
            log.info("우분투 에이전트와 연결되었습니다.")
        if not self.state["agent_seen"]:
            self.state["agent_seen"] = True
            self.save_state()
        return status

    # ---- 백업 ----
    def backups(self):
        """VMGuard가 만든 스냅샷만 오래된 순으로 [(이름, 완료 시각)]."""
        result = []
        for name in self.vm.snapshots():
            if not name.startswith(self.cfg["snapshot_prefix"]):
                continue
            created = self.state["created"].get(name)
            if created is None:
                try:
                    stamp = name[len(self.cfg["snapshot_prefix"]):]
                    created = dt.datetime.strptime(stamp, "%Y%m%d-%H%M%S").timestamp()
                except ValueError:
                    continue  # 사용자가 만든 비슷한 이름의 스냅샷은 건드리지 않는다
            result.append((name, created))
        return sorted(result, key=lambda x: x[1])

    def _delete(self, name):
        self.vm.delete(name)
        self.state["created"].pop(name, None)
        self.save_state()

    def backup(self):
        if self.cfg["discord_approval"] and (self.review_pending() or self.state["pending"] or self.state["locked"]):
            raise VmError("보안 사건을 검토하는 동안 백업 교체를 보류합니다.")
        if self.state["rotation_pending"]:
            self.prune_backups()
        free_gb = shutil.disk_usage(Path(self.cfg["vmx"]).parent).free / 1024 ** 3
        if free_gb < self.cfg["min_free_gb"]:
            raise VmError(f"디스크 여유 공간이 부족합니다 ({free_gb:.1f}GB). 기존 백업은 유지합니다.")
        started = self.now()
        name = self.cfg["snapshot_prefix"] + dt.datetime.fromtimestamp(started).strftime("%Y%m%d-%H%M%S")
        if any(old == name for old, _ in self.backups()):
            raise VmError("같은 초에 생성한 백업이 있습니다. 잠시 후 다시 시도하세요.")
        log.info("백업 시작: %s", name)
        self.vm.snapshot(name)
        self.state["created"][name] = self.now()
        self.state["last_backup"] = started
        self.state["rotation_pending"] = True
        self.save_state()
        self.prune_backups()
        log.info("백업 완료: %s (%.0f초)", name, self.now() - started)
        return name

    def prune_backups(self):
        items = self.backups()
        for name, _ in items[:-self.cfg["max_backups"]]:
            log.info("가장 오래된 백업 삭제: %s", name)
            self._delete(name)
        self.state["rotation_pending"] = False
        self.save_state()

    # ---- 복원 ----
    def lock(self, reason):
        self.state["locked"] = reason
        self.save_state()
        log.critical("자동 동작 중지: %s", reason)
        self.notify(f"{reason}\n\n백업과 복원을 멈췄습니다. 확인 후 'python vmguard.py unlock'을 실행하세요.")

    def power_off(self):
        try:
            self.vm.stop_hard()
        except VmError as e:
            if self.vm.is_running():
                raise
            log.debug("이미 꺼져 있음: %s", e)

    def restore_to(self, name):
        """VM을 끄고 name으로 되돌린 뒤, 그보다 나중의 (오염 의심) 백업을 지운다."""
        items = self.backups()
        self.power_off()
        self.vm.revert(name)
        self.vm.start()
        now = self.now()
        self.state["last_restore"] = {"time": now, "target": name}
        self.state["last_backup"] = now
        self.state["pending"] = None
        self.save_state()
        self.reset_agent()
        log.warning("복원 완료: %s", name)
        created = dict(items)[name]
        for other, t in items:
            if t > created:
                log.warning("복원 시점 이후의 백업 삭제: %s", other)
                try:
                    self._delete(other)
                except VmError as e:
                    log.error("%s", e)

    def respond(self, rule, detail, age):
        """침입 경보 처리: 침입 시작 추정 시각 이전의 가장 최근 백업으로 복원."""
        now = self.now()
        onset = now - max(0.0, age) - self.cfg["safety_margin_sec"]
        if self.cfg["discord_approval"]:
            self.request_approval(rule, onset)
            return
        log.critical("침입 감지 [%s] %s (약 %.0f초 전 시작)", rule, detail, age)
        self.recover(rule, detail, onset)

    def request_approval(self, rule, onset):
        incident = self.state["incident"]
        if not self.review_pending():
            incident = {
                "id": uuid.uuid4().hex, "label": RULE_LABELS.get(rule, "보안 이벤트"),
                "detected_at": int(self.now()), "onset": onset,
                "target": None, "message_id": None, "status": "selecting",
            }
            self.state["incident"] = incident
            self.save_state()
            log.warning("복원 검토 대기: 사건 %s (%s)", incident["id"], incident["label"])
        if incident["status"] == "selecting":
            # 후보 조회가 실패해도 사건을 먼저 기록해 백업 교체를 막는다.
            candidates = [name for name, created in self.backups() if created <= incident["onset"]]
            incident.update(target=candidates[-1] if candidates else None, status="pending")
            self.save_state()

    def review_pending(self):
        incident = self.state["incident"]
        return bool(incident and incident["status"] != "restored")

    def record_discord_warning(self, warning_id, rule):
        warnings = self.state["discord_warnings"]
        if any(w["id"] == warning_id for w in warnings):
            return
        warnings.append({"id": warning_id, "label": RULE_LABELS.get(rule, "보안 경고"), "sent": False})
        self.state["discord_warnings"] = warnings[-50:]
        self.save_state()

    def recover(self, rule, detail, onset):
        # 도중에 오류가 나거나 프로그램이 꺼져도 다음 주기에 이어서 처리한다
        self.state["pending"] = {"rule": rule, "detail": detail, "onset": onset}
        self.save_state()
        now = self.now()
        # 복원할 백업을 고르는 동안 피해가 커지지 않도록 먼저 끈다
        self.power_off()
        items = self.backups()

        last = self.state["last_restore"]
        relapse = last and now - last["time"] < self.cfg["relapse_window_sec"]
        if relapse:
            # 방금 복원한 시점에서도 재발했으므로 더 오래된 백업만 후보로 삼는다
            limit = dict(items).get(last["target"], 0)
            items = [x for x in items if x[1] < limit]
            log.warning("복원 직후 재발했습니다. 더 오래된 백업을 사용합니다.")
        clean = [x for x in items if x[1] <= onset]
        if clean:
            order = clean[::-1]
        else:
            order = items[:1]
            if order:
                log.warning("침입 이전의 백업이 없어 가장 오래된 백업을 사용합니다.")

        for name, _ in order:
            try:
                self.restore_to(name)
            except VmError as e:
                log.error("%s 복원 실패: %s", name, e)
                continue
            self.notify(f"침입을 감지해 우분투를 되돌렸습니다.\n\n원인: {rule}\n{detail}\n복원 시점: {name}")
            return name
        self.power_off()
        self.state["pending"] = None
        self.lock(f"침입을 감지했지만 되돌릴 수 있는 안전한 백업이 없어 VM을 껐습니다. ({rule}: {detail})")
        return None

    # ---- 주기 처리 ----
    def tick(self):
        previous_restore = self.state["last_restore"]
        self.load_state()
        if self.state["last_restore"] != previous_restore:
            self.reset_agent()
        if self.state["locked"]:
            return
        if self.state["pending"]:
            if self.cfg["discord_approval"]:
                self.lock("이전 모드에서 중단된 복원 기록을 호스트에서 확인하세요.")
                return
            log.warning("끝나지 않은 복원을 이어서 진행합니다.")
            self.recover(**self.state["pending"])
            return
        incident = self.state["incident"]
        if self.cfg["discord_approval"] and self.review_pending():
            if incident["status"] == "selecting":
                self.request_approval("", incident["onset"])
            return
        # PC 절전이나 긴 스냅샷 작업으로 멈춰 있던 시간은 에이전트의 침묵으로 세지 않는다
        now, last_tick = self.now(), self.last_tick
        self.last_tick = now
        if last_tick and now - last_tick > 30 and self.changed_at is not None:
            self.changed_at = now
        if not self.vm.is_running():
            self.reset_agent()
            return
        status = self.poll_agent()
        now = self.now()

        if status:
            for w in status.get("warn") or []:
                if not isinstance(w, dict) or not isinstance(w.get("id"), str):
                    continue
                if w.get("id") not in self.seen_warnings:
                    self.seen_warnings.add(w.get("id"))
                    log.warning("의심 징후 [%s] %s", w.get("rule"), w.get("detail"))
                    if self.cfg["discord_approval"]:
                        self.record_discord_warning(w["id"], str(w.get("rule")))
            alert = status.get("alert")
            if isinstance(alert, dict):
                age = alert.get("age")
                if type(age) in (float, int) and 0 <= age <= 365 * 86400 and math.isfinite(age):
                    self.respond(str(alert.get("rule")), str(alert.get("detail")), age)
                elif self.cfg["discord_approval"]:
                    self.request_approval(str(alert.get("rule")), 0)
                return

        silent = now - self.changed_at
        healthy = self.live and silent < max(30, self.cfg["poll_sec"] * 4)
        if self.state["agent_seen"] and silent >= self.cfg["agent_silent_sec"]:
            if self.cfg["on_agent_silent"] == "restore":
                self.respond("agent-silent", "에이전트 응답이 끊겼습니다.", silent)
                return
            if not self.silent_reported:
                self.silent_reported, self.live = True, False
                if self.cfg["discord_approval"]:
                    self.record_discord_warning(uuid.uuid4().hex, "agent-silent")
                log.error("에이전트 응답이 %.0f초간 없습니다. 기존 백업 보호를 위해 새 백업을 보류합니다.", silent)
                self.notify("우분투 에이전트의 응답이 끊겼습니다.\n악성코드가 종료시켰을 수 있으니 확인하세요.\n"
                            "기존 백업을 보호하기 위해 새 백업을 보류합니다.")

        due = now - self.state["last_backup"] >= self.cfg["backup_interval_sec"]
        if now < self.retry_at or not (due or self.state["rotation_pending"]):
            return
        if self.state["agent_seen"]:
            if not healthy:
                return  # 상태를 확신할 수 없을 때는 정상 백업을 밀어내지 않는다
        elif silent < 15:
            return  # 에이전트가 있는지 확인할 시간을 준다
        else:
            log.warning("에이전트가 설치되지 않았습니다. 백업만 하고 침입 감지는 하지 않습니다.")
        try:
            if due:
                self.backup()
            else:
                self.prune_backups()
        except VmError as e:
            self.retry_at = self.now() + 60
            log.error("백업 실패, 60초 뒤 재시도: %s", e)


@contextlib.contextmanager
def file_lock(path, wait=0.0):
    """프로세스 사이의 잠금. wait초 안에 얻지 못하면 TimeoutError."""
    with open(path, "a+b") as f:
        deadline = time.monotonic() + wait
        while True:
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError from None
                time.sleep(0.2)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def setup_logging(data_dir):
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handlers = [logging.handlers.RotatingFileHandler(
        Path(data_dir) / "vmguard.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")]
    if sys.stdout:  # pythonw에서는 None
        handlers.append(logging.StreamHandler(sys.stdout))
    for h in handlers:
        h.setFormatter(fmt)
        log.addHandler(h)


def run_loop(guard, op_lock):
    log.info("감시 시작: %s (%d초 간격, 최대 %d개)", guard.cfg["vmx"],
             guard.cfg["backup_interval_sec"], guard.cfg["max_backups"])
    if guard.state["locked"]:
        log.error("잠금 상태입니다: %s ('unlock' 필요)", guard.state["locked"])
    while True:
        try:
            with file_lock(op_lock, wait=1):
                guard.tick()
        except TimeoutError:
            pass  # 다른 창에서 수동 백업/복원 중
        except VmError as e:
            log.error("%s", e)
        except Exception:
            log.exception("예상하지 못한 오류")
        time.sleep(guard.cfg["poll_sec"])


def print_status(guard):
    s = guard.state
    print("VM      :", "실행 중" if guard.vm.is_running() else "꺼짐")
    print("에이전트:", "연결된 적 있음" if s["agent_seen"] else "연결된 적 없음")
    print("잠금    :", s["locked"] or "없음")
    if s["incident"]:
        incident = s["incident"]
        print("보안 사건:", incident["id"], incident["status"], incident["target"] or "복원 후보 없음")
    items = guard.backups()
    print(f"백업    : {len(items)}/{guard.cfg['max_backups']}개")
    for name, t in items:
        print("  ", name, dt.datetime.fromtimestamp(t).strftime("(%Y-%m-%d %H:%M:%S)"))
    if s["last_restore"]:
        when = dt.datetime.fromtimestamp(s["last_restore"]["time"])
        print("최근 복원:", s["last_restore"]["target"], when.strftime("(%Y-%m-%d %H:%M:%S)"))


def main():
    ap = argparse.ArgumentParser(description="VMware 우분투 자동 백업/침입 복원")
    ap.add_argument("--config", default=str(HERE / "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="자동 백업과 감시 시작")
    sub.add_parser("status", help="현재 상태와 백업 목록")
    sub.add_parser("backup", help="지금 바로 백업")
    r = sub.add_parser("restore", help="수동 복원 (기본: 가장 최근 백업)")
    r.add_argument("name", nargs="?")
    r.add_argument("--yes", action="store_true", help="확인 질문 생략")
    sub.add_parser("unlock", help="잠금 해제")
    args = ap.parse_args()

    if sys.stdout:
        sys.stdout.reconfigure(errors="replace")
    cfg = load_config(args.config)
    guard = Guard(cfg)
    setup_logging(cfg["data_dir"])
    op_lock = guard.data / "op.lock"

    if args.cmd == "run":
        try:
            with file_lock(guard.data / "run.lock"):
                run_loop(guard, op_lock)
        except TimeoutError:
            raise SystemExit("VMGuard가 이미 실행 중입니다.")
        except KeyboardInterrupt:
            log.info("감시 종료")
        return
    if args.cmd == "status":
        print_status(guard)
        return

    try:
        with file_lock(op_lock, wait=300):
            guard.load_state()
            if args.cmd == "backup":
                guard.backup()
            elif args.cmd == "unlock":
                guard.state.update(locked=None, last_restore=None, pending=None, incident=None)
                guard.save_state()
                print("잠금을 해제했습니다.")
            elif args.cmd == "restore":
                names = [n for n, _ in guard.backups()]
                if not names:
                    raise SystemExit("백업이 없습니다.")
                name = args.name or names[-1]
                if name not in names:
                    raise SystemExit("그런 백업이 없습니다. 목록: " + ", ".join(names))
                if not args.yes:
                    print(f"{name}(으)로 되돌립니다. 현재 상태와 그 이후의 백업은 사라집니다.")
                    if input("계속할까요? (y/N) ").strip().lower() != "y":
                        return
                guard.restore_to(name)
                if guard.state["incident"]:
                    guard.state["incident"].update(status="restored")
                    guard.save_state()
    except TimeoutError:
        raise SystemExit("다른 작업이 진행 중입니다. 잠시 후 다시 시도하세요.")
    except VmError as e:
        raise SystemExit(f"오류: {e}")


if __name__ == "__main__":
    main()
