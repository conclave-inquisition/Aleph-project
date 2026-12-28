"""python -m unittest discover -s tests  (vmguard 폴더에서 실행, 실제 VM은 건드리지 않음)"""
import base64
import json
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "guest")]
import vmguard  # noqa: E402
import vmguard_agent as agent  # noqa: E402
import vmguard_setup as setup  # noqa: E402

logging.disable(logging.CRITICAL)
agent.log = lambda msg: None


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


class FakeVM:
    """스냅샷 트리 대신 이름 목록만 흉내 낸다."""

    def __init__(self, clock):
        self.clock, self.names, self.running = clock, ["my-own"], True
        self.value, self.seq, self.alert, self.agent = "", 0, None, True
        self.reverted, self.fail_revert, self.fail_list = [], set(), 0

    def is_running(self):
        return self.running

    def snapshots(self):
        if self.fail_list:
            self.fail_list -= 1
            raise vmguard.VmError("list")
        return list(self.names)

    def snapshot(self, name):
        self.clock.t += 5
        self.names.append(name)

    def delete(self, name):
        self.names.remove(name)

    def revert(self, name):
        if name in self.fail_revert:
            raise vmguard.VmError("revert")
        assert not self.running
        self.reverted.append(name)
        self.alert = None

    def start(self):
        self.running = True

    def stop_hard(self):
        if not self.running:
            raise vmguard.VmError("not running")
        self.running = False

    def read_status(self):
        if self.agent and self.running:
            self.seq += 1
            data = {"seq": self.seq, "alert": self.alert, "warn": []}
            self.value = base64.b64encode(json.dumps(data).encode()).decode()
        return self.value


class HostTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.clock = Clock()
        self.vm = FakeVM(self.clock)
        self.cfg = dict(vmguard.DEFAULTS, vmx=str(Path(tmp.name) / "x.vmx"), data_dir=tmp.name, min_free_gb=0)
        self.popups = []
        self.g = self.new_guard()

    def new_guard(self):
        return vmguard.Guard(self.cfg, self.vm, self.clock, self.popups.append)

    def advance(self, sec):
        end = self.clock.t + sec
        while self.clock.t < end:
            self.clock.t += 3
            self.g.tick()

    def ours(self):
        return [n for n in self.vm.names if n.startswith("VMGuard-")]

    def test_rotation_every_10_minutes(self):
        self.advance(30)
        self.assertEqual(len(self.ours()), 1)
        first = self.ours()[0]
        self.advance(560)
        self.assertEqual(len(self.ours()), 1)
        self.advance(1000)
        self.assertEqual(len(self.ours()), 3)
        self.assertIn(first, self.ours())
        self.advance(600)
        self.assertEqual(len(self.ours()), 3)
        self.assertNotIn(first, self.ours())
        self.assertIn("my-own", self.vm.names)

    def test_restore_latest_before_detection(self):
        self.advance(1300)
        names = self.ours()
        self.advance(100)
        self.vm.alert = {"rule": "canary", "detail": "x", "age": 2}
        self.advance(3)
        self.assertEqual(self.vm.reverted, [names[-1]])
        self.assertTrue(self.vm.running)
        self.assertEqual(self.ours(), names)

    def test_backup_after_intrusion_is_skipped_and_deleted(self):
        self.advance(1300)
        names = self.ours()
        since_last = self.clock.t - self.g.state["created"][names[-1]]
        self.vm.alert = {"rule": "canary", "detail": "x", "age": since_last + 60}
        self.advance(3)
        self.assertEqual(self.vm.reverted, [names[-2]])
        self.assertNotIn(names[-1], self.ours())

    def test_relapse_goes_older_then_powers_off(self):
        self.advance(1300)
        names = self.ours()
        for _ in range(4):
            self.advance(60)
            self.vm.alert = {"rule": "foreign-login", "detail": "x", "age": 0}
            self.advance(3)
        self.assertEqual(self.vm.reverted, names[::-1])
        self.assertFalse(self.vm.running)
        self.assertTrue(self.g.state["locked"])
        self.assertEqual(self.ours(), names[:1])

    def test_failed_revert_tries_older(self):
        self.advance(1300)
        names = self.ours()
        self.advance(100)
        self.vm.fail_revert = {names[-1]}
        self.vm.alert = {"rule": "canary", "detail": "x", "age": 0}
        self.advance(3)
        self.assertEqual(self.vm.reverted, [names[-2]])

    def test_interrupted_recovery_resumes_after_restart(self):
        self.advance(700)
        names = self.ours()
        self.advance(100)
        self.vm.alert = {"rule": "canary", "detail": "x", "age": 0}
        self.vm.fail_list = 1
        with self.assertRaises(vmguard.VmError):
            self.advance(3)
        self.assertFalse(self.vm.running)
        self.g = self.new_guard()
        self.advance(3)
        self.assertEqual(self.vm.reverted, [names[-1]])
        self.assertIsNone(self.g.state["pending"])

    def test_stale_alert_value_is_ignored(self):
        self.advance(700)
        self.vm.alert = {"rule": "canary", "detail": "x", "age": 0}
        self.vm.read_status()
        self.vm.agent = False
        self.g = self.new_guard()
        self.advance(60)
        self.assertEqual(self.vm.reverted, [])

    def test_silent_agent_holds_backups(self):
        self.advance(1300)
        names = self.ours()
        self.vm.agent = False
        self.advance(3000)
        self.assertEqual(self.ours(), names)
        self.assertEqual(len(self.popups), 1)
        self.vm.agent = True
        self.advance(30)
        self.assertNotEqual(self.ours(), names)

    def test_host_sleep_is_not_silence(self):
        self.cfg["on_agent_silent"] = "restore"
        self.advance(700)
        self.vm.agent = False
        self.clock.t += 8 * 3600
        self.g.tick()
        self.vm.agent = True
        self.advance(30)
        self.assertEqual(self.vm.reverted, [])

    def test_no_agent_still_backs_up_and_off_vm_does_not(self):
        self.vm.agent = False
        self.advance(30)
        self.assertEqual(len(self.ours()), 1)
        self.vm.running = False
        self.advance(1300)
        self.assertEqual(len(self.ours()), 1)


class SetupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def make_vm(self, folder, guest, encoding="utf-8", extra=""):
        d = self.dir / folder
        d.mkdir(parents=True)
        p = d / "vm.vmx"
        p.write_bytes(f'displayName = "{d.name}"\nguestOS = "{guest}"\nmemsize = "16384"\n{extra}'.encode(encoding))
        return str(p)

    def test_finds_vms_with_korean_paths_ubuntu_first(self):
        win = self.make_vm("윈도우", "windows9-64", "mbcs")
        ubuntu = self.make_vm("내 우분투", "ubuntu-64")
        extra = self.make_vm("Documents/Virtual Machines/srv", "ubuntu-64")
        (self.dir / "VMware").mkdir()
        (self.dir / "VMware" / "inventory.vmls").write_bytes(
            f'.encoding = "windows-949"\nvmlist1.config = "{win}"\nvmlist2.config = "{ubuntu}"\n'
            f'vmlist3.config = "{self.dir}\\gone.vmx"\nvmlist4.config = ""\n'.encode("mbcs"))
        vms = setup.find_vms(None, self.dir, self.dir)
        self.assertEqual([p for p, _ in vms], [ubuntu, extra, win])
        self.assertEqual(vms[2][1]["name"], "윈도우")

    def test_config_keeps_user_settings_and_loads(self):
        vmx = self.make_vm("u", "ubuntu-64")
        path = self.dir / "config.json"
        path.write_text('{"vmrun": "X:/old", "vmx": "X:/old.vmx", "max_backups": 2}', encoding="utf-8")
        with self.assertRaises(SystemExit):
            vmguard.load_config(path)
        setup.write_config(path, sys.executable, vmx, setup.vmx_info(vmx))
        cfg = vmguard.load_config(path)
        self.assertEqual((cfg["vmx"], cfg["max_backups"], cfg["min_free_gb"]), (vmx, 2, 21))

    def test_encrypted_vm_is_recognised(self):
        self.assertTrue(setup.vmx_info(self.make_vm("e", "ubuntu-64", extra='encryption.keySafe = "x"'))["encrypted"])

    def test_state_of_another_vm_is_ignored(self):
        cfg = dict(vmguard.DEFAULTS, vmx="A.vmx", data_dir=str(self.dir))
        g = vmguard.Guard(cfg, object())
        g.state["locked"] = "old"
        g.save_state()
        self.assertEqual(vmguard.Guard(cfg, object()).state["locked"], "old")
        self.assertIsNone(vmguard.Guard(dict(cfg, vmx="B.vmx"), object()).state["locked"])


class AgentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.clock = Clock()
        self.cfg = json.loads(json.dumps(agent.DEFAULTS))
        self.cfg.update(watch_dirs=[self.dir], malware_only_dirs=[])
        self.rep = agent.Reporter(self.cfg, self.clock)

    def rule(self):
        return self.rep.alert and self.rep.alert["rule"]

    def test_canary(self):
        for damage in ("modify", "rename"):
            with self.subTest(damage):
                rep = agent.Reporter(self.cfg, self.clock)
                home = os.path.join(self.dir, damage)
                os.mkdir(home)
                c = agent.Canaries(rep, home, [(home, 0, 0)])
                c.setup()
                c.check()
                self.assertIsNone(rep.alert)
                self.clock.t += 2
                path = next(iter(c.files))
                if damage == "modify":
                    Path(path).write_bytes(os.urandom(5000))
                else:
                    os.rename(path, path + ".locked")
                c.check()
                self.assertEqual(rep.alert["rule"], "canary")
                self.clock.t += 3
                status = json.loads(base64.b64decode(rep.payload()))
                self.assertEqual(status["alert"]["age"], 5)

    def test_mass_encryption_vs_normal_files(self):
        s = agent.FileScanner(self.cfg, self.rep)
        for i in range(30):
            Path(self.dir, f"doc{i}.txt").write_text("평범한 문서 내용입니다. " * 300, encoding="utf-8")
        s.scan()
        for i in range(60):
            Path(self.dir, f"img{i}.png").write_bytes(b"\x89PNG" + os.urandom(5000))
            Path(self.dir, f"src{i}.py").write_text("print('hello')\n" * 200)
        s.scan()
        self.assertIsNone(self.rule())
        self.clock.t += 10
        for i in range(30):
            Path(self.dir, f"doc{i}.txt").write_bytes(os.urandom(5000))
        s.scan()
        self.assertEqual(self.rule(), "mass-encryption")

    def test_ransom_notes(self):
        s = agent.FileScanner(self.cfg, self.rep)
        s.scan()
        for d in "abc":
            os.mkdir(os.path.join(self.dir, d))
            Path(self.dir, d, "HOW_TO_DECRYPT.txt").write_text("pay")
        s.scan()
        self.assertEqual(self.rule(), "ransom-note")

    def test_ssh(self):
        def run(*lines):
            rep = agent.Reporter(self.cfg, self.clock)
            w = agent.SshWatcher(self.cfg, rep)
            for line in lines:
                w.feed(line)
            return rep
        ok = "Accepted password for user from {} port 22 ssh2"
        bad = "Failed password for invalid user admin from 192.168.0.9 port 22 ssh2"
        self.assertIsNone(run(ok.format("192.168.0.9")).alert)
        self.assertEqual(run(ok.format("8.8.8.8")).alert["rule"], "foreign-login")
        failed = run(*[bad] * 12)
        self.assertIsNone(failed.alert)
        self.assertEqual([w["rule"] for w in failed.warnings], ["bruteforce"])
        self.assertEqual(run(*[bad] * 12, ok.format("192.168.0.9")).alert["rule"], "bruteforce-login")


if __name__ == "__main__":
    unittest.main()
