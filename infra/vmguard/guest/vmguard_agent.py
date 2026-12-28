#!/usr/bin/env python3
"""VMGuard 우분투 에이전트: 침입 징후를 찾아 VMware guestinfo로 호스트에 알린다.

root 권한의 systemd 서비스로 실행한다. 설정은 /etc/vmguard/agent.json.
  --rebaseline : 미끼 파일을 다시 만들고 현재 상태를 정상으로 등록
"""
import base64
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import Counter, defaultdict, deque

CONFIG_PATH = "/etc/vmguard/agent.json"
STATE_DIR = "/var/lib/vmguard"
CANARY_DIR = "000_DO_NOT_TOUCH_vmguard"
CANARY_FILES = ("000_accounts.xlsx", "000_contract.docx", "000_photo.jpg", "zzz_backup.pdf")

DEFAULTS = {
    "watch_dirs": ["/home", "/root", "/srv", "/var/www"],
    # 악성코드 검사(ClamAV)만 하는 폴더
    "malware_only_dirs": ["/tmp", "/var/tmp", "/dev/shm"],
    "exclude_dirs": [".cache", ".git", "node_modules", "snap", ".mozilla", ".config", ".local",
                     ".thunderbird", ".gnupg", ".venv", "venv", "__pycache__", ".npm", ".cargo", ".vscode-server"],
    "max_files": 200000,
    "scan_interval_sec": 10,
    # 이 대역이 아닌 곳에서 로그인에 성공하면 침입으로 본다
    "allowed_login_nets": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                           "fe80::/10"],
    "bruteforce_failures": 10,
    "encrypted_files_threshold": 20,
    "window_sec": 120,
    # restore = 되돌리기, warn = 호스트 로그에만 기록, off = 무시
    "actions": {
        "canary": "restore",            # 미끼 파일이 변경/삭제됨
        "mass-encryption": "restore",   # 짧은 시간에 많은 파일이 암호화됨
        "ransom-note": "restore",       # 랜섬노트가 여러 폴더에 생김
        "malware": "restore",           # ClamAV가 악성코드 발견
        "foreign-login": "restore",     # 허용 대역 밖에서 SSH 로그인 성공
        "bruteforce-login": "restore",  # 여러 번 실패한 IP가 로그인 성공
        "root-account": "restore",      # UID 0 계정이 새로 생김
        "preload-rootkit": "restore",   # /etc/ld.so.preload 변경
        "shm-process": "restore",       # /dev/shm에서 프로그램 실행
        "bruteforce": "warn",           # 로그인 실패 반복 (아직 침입은 아님)
        "system-file": "warn",          # 계정/권한/예약작업/SSH 키 파일 변경
        "tmp-process": "warn",          # /tmp에서 프로그램 실행
    },
}

ENCRYPTED_EXT = re.compile(
    r"\.(locked|lockbit|encrypted|enc|crypt|crypted|cry|wncry|wcry|ryuk|conti|akira|clop|blackcat|babuk|"
    r"royal|ransom|locky|cerber|zepto|phobos|dharma|makop|deadbolt|qlocker|monti|play|rhysida|medusa)$", re.I)
NOTE_NAME = re.compile(
    r"^(how[_ -]?to[_ -]?(decrypt|restore|recover)|(read|recover|restore|decrypt|unlock)[_ -]?(me|my|your)?[_ -]?files"
    r"|_?readme_?for_?decrypt|decrypt[_ -]?instructions?|akira_readme|.*ransom[_ -]?note).*\.(txt|html?|hta)$", re.I)
# 원래 엔트로피가 높은 정상 파일 형식
KNOWN_MAGIC = (
    b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"7z\xbc\xaf", b"Rar!", b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18", b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"%PDF", b"ID3", b"\xff\xfb", b"\xff\xf3",
    b"OggS", b"fLaC", b"\x1a\x45\xdf\xa3", b"\x7fELF", b"MZ", b"SQLite", b"wOFF", b"wOF2", b"!<arch>",
    b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda", b"\x85", b"\x8c", b"-----BEGIN", b"\xd0\xcf\x11\xe0",
    b"\x03\xd9\xa2\x9a")


def log(msg):
    print(msg, flush=True)


def load_config():
    cfg = json.loads(json.dumps(DEFAULTS))
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as f:
            user = json.load(f)
        cfg["actions"].update(user.pop("actions", {}))
        cfg.update(user)
    return cfg


def looks_encrypted(head):
    """앞부분이 무작위에 가깝고 알려진 형식이 아니면 True."""
    n = len(head)
    if n < 512 or head.startswith(KNOWN_MAGIC) or head[4:8] == b"ftyp":
        return False
    entropy = -sum(c / n * math.log2(c / n) for c in Counter(head).values())
    return entropy > (7.8 if n >= 4096 else 7.5 if n >= 2048 else 7.0)


class Reporter:
    """경보를 모아 상태 변수로 내보낸다."""

    def __init__(self, cfg, clock=time.monotonic):
        self.actions, self.clock = cfg["actions"], clock
        self.lock = threading.Lock()
        self.alert = None
        self.alert_since = 0.0
        self.warnings = deque(maxlen=5)
        self.recent = {}
        self.boot, self.seq = uuid.uuid4().hex[:8], 0

    def report(self, rule, detail, started=None):
        """started: 징후가 시작된 monotonic 시각. 호스트가 그 이전 백업을 고르는 데 쓴다."""
        action = self.actions.get(rule, "warn")
        if action == "off":
            return
        now = self.clock()
        since = now if started is None else started
        detail = str(detail)[:200]
        with self.lock:
            if action == "restore":
                if self.alert is None:
                    self.alert, self.alert_since = {"rule": rule, "detail": detail}, since
                    log(f"[침입] {rule}: {detail}")
                else:
                    self.alert_since = min(self.alert_since, since)
            elif now - self.recent.get((rule, detail), -1e9) > 600:
                self.recent[(rule, detail)] = now
                self.warnings.append({"id": uuid.uuid4().hex[:12], "rule": rule, "detail": detail})
                log(f"[의심] {rule}: {detail}")

    def payload(self):
        with self.lock:
            self.seq += 1
            alert = None
            if self.alert:
                alert = dict(self.alert, age=round(self.clock() - self.alert_since, 1))
            data = {"v": 1, "boot": self.boot, "seq": self.seq, "alert": alert, "warn": list(self.warnings)}
        return base64.b64encode(json.dumps(data).encode()).decode()


class Canaries:
    """랜섬웨어만 건드릴 만한 미끼 파일."""

    def __init__(self, reporter, state_dir=STATE_DIR, homes=None):
        self.reporter = reporter
        self.manifest = os.path.join(state_dir, "canaries.json")
        self.homes = homes if homes is not None else self.find_homes()
        self.files = {}  # 경로 -> sha256
        self.stats = {}  # 내용을 다시 읽지 않기 위한 (mtime, ctime, size)
        self.last_ok = reporter.clock()

    @staticmethod
    def find_homes():
        import pwd
        found = []
        for p in pwd.getpwall():
            if (1000 <= p.pw_uid < 60000) and os.path.isdir(p.pw_dir) and p.pw_dir != "/":
                found.append((p.pw_dir, p.pw_uid, p.pw_gid))
        return found

    def setup(self, rebuild=False):
        if os.path.exists(self.manifest) and not rebuild:
            with open(self.manifest, encoding="utf-8") as f:
                self.files = json.load(f)
            return
        self.files, self.stats = {}, {}
        for home, uid, gid in self.homes:
            try:
                self._create(os.path.join(home, CANARY_DIR), uid, gid)
            except OSError as e:
                log(f"미끼 파일을 만들 수 없습니다 ({home}): {e}")
        tmp = self.manifest + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.files, f)
        os.replace(tmp, self.manifest)
        log(f"미끼 파일 {len(self.files)}개 준비 완료")

    def _create(self, folder, uid, gid):
        # 사용자 폴더에서 root로 쓰므로 심볼릭 링크는 따라가지 않는다
        if os.path.islink(folder):
            raise OSError("심볼릭 링크입니다")
        os.makedirs(folder, mode=0o755, exist_ok=True)
        chown = getattr(os, "lchown", None)
        for name in CANARY_FILES:
            path = os.path.join(folder, name)
            if os.path.lexists(path):
                os.unlink(path)
            data = (f"VMGuard decoy file. Do not edit or delete. {uuid.uuid4()}\n" * 200).encode()
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(path, flags, 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            if chown:
                chown(path, uid, gid)
            self.files[path] = hashlib.sha256(data).hexdigest()
        if chown:
            chown(folder, uid, gid)

    def check(self):
        for path, digest in self.files.items():
            try:
                st = os.lstat(path)
                sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size)
                if self.stats.get(path) == sig:
                    continue
                with open(path, "rb") as f:
                    ok = hashlib.sha256(f.read(1_000_000)).hexdigest() == digest
                if ok:
                    self.stats[path] = sig
                    continue
                what = "변경됨"
            except FileNotFoundError:
                what = "삭제 또는 이름 변경됨"
            except OSError as e:
                what = f"읽을 수 없음 ({e.strerror})"
            self.reporter.report("canary", f"미끼 파일 {what}: {path}", self.last_ok)
            return
        self.last_ok = self.reporter.clock()


class FileScanner:
    """감시 폴더의 변경 파일을 훑어 대량 암호화와 랜섬노트를 찾는다."""

    def __init__(self, cfg, reporter, on_changed=None):
        self.cfg, self.reporter, self.on_changed = cfg, reporter, on_changed
        self.malware_only = tuple(os.path.join(d, "") for d in cfg["malware_only_dirs"])
        self.exclude = set(cfg["exclude_dirs"]) | {CANARY_DIR}
        self.known = None
        self.hits = {}   # 암호화된 것으로 보이는 파일 -> 발견 구간의 시작 시각
        self.notes = {}  # 랜섬노트가 생긴 폴더 -> 시각
        self.last_scan = None

    def walk(self):
        found, stack = {}, self.cfg["malware_only_dirs"] + self.cfg["watch_dirs"]
        while stack:
            try:
                with os.scandir(stack.pop()) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if e.name not in self.exclude:
                                    stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                st = e.stat(follow_symlinks=False)
                                found[e.path] = (st.st_mtime_ns, st.st_ctime_ns, st.st_size)
                                if len(found) >= self.cfg["max_files"]:
                                    self.reporter.report("scan-limit", "감시 파일 수 한도를 넘어 일부만 감시합니다.")
                                    return found
                        except OSError:
                            continue
            except OSError:
                continue
        return found

    def scan(self):
        started = self.reporter.clock()
        current = self.walk()
        previous, self.known = self.known, current
        since, self.last_scan = self.last_scan, started
        if previous is None:
            return
        changed = [p for p, sig in current.items() if previous.get(p) != sig]
        for path in changed:
            if path.startswith(self.malware_only):
                continue
            name = os.path.basename(path)
            if path not in previous and NOTE_NAME.match(name):
                self.notes[os.path.dirname(path)] = since
            try:
                with open(path, "rb") as f:
                    head = f.read(4096)
            except OSError:
                continue
            if looks_encrypted(head) or (ENCRYPTED_EXT.search(name) and path not in previous):
                self.hits[path] = since
        limit = started - self.cfg["window_sec"]
        self.hits = {p: t for p, t in self.hits.items() if t >= limit}
        self.notes = {p: t for p, t in self.notes.items() if t >= limit}
        if len(self.hits) >= self.cfg["encrypted_files_threshold"]:
            self.reporter.report("mass-encryption", f"암호화된 파일 {len(self.hits)}개 (예: {next(iter(self.hits))})",
                                 min(self.hits.values()))
        if len(self.notes) >= 3:
            self.reporter.report("ransom-note", f"랜섬노트가 {len(self.notes)}개 폴더에 생김",
                                 min(self.notes.values()))
        if changed and self.on_changed:
            self.on_changed(changed, since)


class ClamScanner:
    """ClamAV 데몬이 있으면 새로 생기거나 바뀐 파일을 검사한다."""

    def __init__(self, reporter):
        self.reporter, self.exe = reporter, shutil.which("clamdscan")
        self.pending, self.event = deque(maxlen=20000), threading.Event()

    def add(self, paths, since):
        if self.exe:
            self.pending.extend((p, since) for p in paths if "\n" not in p)
            self.event.set()

    def run(self):
        while True:
            self.event.wait()
            self.event.clear()
            batch = {}
            while self.pending:
                path, since = self.pending.popleft()
                batch.setdefault(path, since)
            if batch:
                self.scan(batch)

    def scan(self, batch):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", errors="surrogateescape") as f:
            f.write("\n".join(batch) + "\n")
            f.flush()
            p = subprocess.run([self.exe, "--fdpass", "--no-summary", "--infected", "--file-list=" + f.name],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, errors="surrogateescape")
        if p.returncode == 1:
            for line in p.stdout.splitlines():
                if line.endswith(" FOUND"):
                    path = line[:-6].rsplit(": ", 1)[0]
                    self.reporter.report("malware", ascii(line[:-6]), batch.get(path, min(batch.values())))
        elif p.returncode > 1 and "ERROR: Could not connect" in p.stdout + p.stderr:
            self.reporter.report("clamav-down", "ClamAV 데몬에 연결할 수 없어 악성코드 검사를 못 합니다.")


class SshWatcher:
    FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?.* from (\S+) port \d+")
    ACCEPTED = re.compile(r"^Accepted \S+ for (\S+) from (\S+) port \d+")

    def __init__(self, cfg, reporter):
        self.reporter, self.limit = reporter, cfg["bruteforce_failures"]
        self.nets = [ipaddress.ip_network(n) for n in cfg["allowed_login_nets"]]
        self.failures = defaultdict(deque)

    def allowed(self, ip):
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False
        addr = getattr(addr, "ipv4_mapped", None) or addr
        return any(addr in n for n in self.nets if n.version == addr.version)

    def feed(self, line):
        now = self.reporter.clock()
        m = self.FAILED.match(line)
        if m:
            q = self.failures[m[1]]
            q.append(now)
            while q[0] < now - 600:
                q.popleft()
            if len(q) == self.limit:
                self.reporter.report("bruteforce", f"{m[1]}에서 로그인 {self.limit}회 실패")
            if len(self.failures) > 5000:  # 분산 공격으로 메모리가 늘지 않게
                self.failures = defaultdict(deque, {k: v for k, v in self.failures.items() if v[-1] > now - 600})
            return
        m = self.ACCEPTED.match(line)
        if not m:
            return
        user, ip = m[1], m[2]
        failed = [t for t in self.failures.get(ip, ()) if t > now - 600]
        if not self.allowed(ip):
            self.reporter.report("foreign-login", f"허용되지 않은 {ip}에서 {user} 로그인")
        elif len(failed) >= self.limit:
            self.reporter.report("bruteforce-login", f"{len(failed)}회 실패한 {ip}에서 {user} 로그인 성공")

    def run(self):
        while True:
            try:
                p = subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "cat", "-t", "sshd", "-t", "sshd-session"],
                                     stdout=subprocess.PIPE, universal_newlines=True, errors="replace")
                for line in p.stdout:
                    self.feed(line.strip())
            except OSError as e:
                log(f"journalctl 실행 실패: {e}")
            time.sleep(5)


class SystemWatcher:
    """계정, 권한, 자동 실행 파일과 의심스러운 프로세스를 확인한다."""

    def __init__(self, reporter):
        self.reporter = reporter
        self.files = self.roots = self.preload = None

    @staticmethod
    def targets():
        paths = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/etc/rc.local",
                 "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys"]
        for d in ("/etc/sudoers.d", "/etc/cron.d", "/var/spool/cron/crontabs", "/etc/systemd/system"):
            try:
                paths += [e.path for e in os.scandir(d) if e.is_file(follow_symlinks=False)]
            except OSError:
                pass
        try:
            paths += [os.path.join(e.path, ".ssh/authorized_keys") for e in os.scandir("/home")]
        except OSError:
            pass
        return paths

    @staticmethod
    def digest(path):
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read(5_000_000)).hexdigest()
        except OSError:
            return None

    def check(self):
        files = {p: self.digest(p) for p in self.targets()}
        files = {p: d for p, d in files.items() if d}
        try:
            with open("/etc/passwd", encoding="utf-8", errors="replace") as f:
                rows = [line.split(":") for line in f]
            roots = {r[0] for r in rows if len(r) > 2 and r[2] == "0"}
        except OSError:
            roots = self.roots or set()
        preload = self.digest("/etc/ld.so.preload")
        if self.files is not None:
            for p in sorted(files.keys() | self.files.keys()):
                if files.get(p) != self.files.get(p):
                    self.reporter.report("system-file", f"시스템 파일 변경: {p}")
            if roots - self.roots:
                self.reporter.report("root-account", f"관리자(UID 0) 계정 추가: {', '.join(sorted(roots - self.roots))}")
            if preload and preload != self.preload:
                self.reporter.report("preload-rootkit", "/etc/ld.so.preload가 생기거나 변경됨")
        self.files, self.roots, self.preload = files, roots, preload

        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            if exe.startswith("/dev/shm/"):
                self.reporter.report("shm-process", f"/dev/shm에서 실행: {exe}")
            elif exe.startswith(("/tmp/", "/var/tmp/")):
                self.reporter.report("tmp-process", f"임시 폴더에서 실행: {exe}")


def every(seconds, func):
    """func을 주기적으로 실행하는 데몬 스레드."""
    def loop():
        while True:
            try:
                func()
            except Exception as e:  # 한 검사의 오류가 감시 전체를 멈추지 않게
                log(f"검사 오류 ({getattr(func, '__qualname__', func)}): {e!r}")
            time.sleep(seconds)
    threading.Thread(target=loop, daemon=True).start()


def main():
    if os.geteuid() != 0:
        sys.exit("root 권한이 필요합니다.")
    rpctool = shutil.which("vmware-rpctool")
    if not rpctool:
        sys.exit("vmware-rpctool이 없습니다. 'sudo apt install open-vm-tools'를 실행하세요.")
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    cfg = load_config()
    reporter = Reporter(cfg)
    canaries = Canaries(reporter)
    if "--rebaseline" in sys.argv:
        canaries.setup(rebuild=True)
        return
    canaries.setup()

    clam, ssh = ClamScanner(reporter), SshWatcher(cfg, reporter)
    scanner, system = FileScanner(cfg, reporter, clam.add), SystemWatcher(reporter)
    every(2, canaries.check)
    every(cfg["scan_interval_sec"], scanner.scan)
    every(5, system.check)
    every(5, ssh.run)
    every(5, clam.run)
    log("VMGuard 에이전트 시작 (ClamAV: %s)" % ("사용" if clam.exe else "없음"))

    failing = False
    while True:
        try:
            p = subprocess.run([rpctool, "info-set guestinfo.vmguard.status " + reporter.payload()],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10)
            error = None if p.returncode == 0 else (p.stderr or p.stdout).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            error = str(e)
        if error and not failing:
            log(f"호스트에 상태를 보낼 수 없습니다: {error}")
        failing = bool(error)
        time.sleep(2)


if __name__ == "__main__":
    main()
