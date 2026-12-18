"""`elevated` tier (concept-butler §4): never-list, two approvals, cage, snapshot, audit."""

import asyncio
import os
import subprocess

import pytest
from conftest import AGENT, OWNER, run

from tuxbutler import broker as broker_mod
from tuxbutler import tools
from tuxbutler.actions import ACTIONS, ELEVATED_COMMAND, ELEVATED_REASON, elevated_refused
from tuxbutler.broker import (Authorizer, ElevatedSnapshotter, SnapshotError, cage_argv,
                              proc_start_time)
from tuxbutler.chat import elevated_block
from tuxbutler.validate import ValidationError

CMD = "apt-get install -f\necho $HOME done"
REASON = "dpkg was interrupted; this finishes the half-done install."


class FakeAuth:
    def __init__(self, ok):
        self.ok, self.calls = ok, []

    def check(self, pid, uid, start=None):
        self.calls.append((pid, uid, start))
        return (True, "authorized") if self.ok else (False, "pkcheck exit 3")


class FakeSnap:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, []

    def take(self, rid):
        self.calls.append(rid)
        if self.fail:
            raise SnapshotError("tar exit 2")
        return f"20261212T120000Z-{rid}"


def records(audit, rid):
    return [r for r in audit.tail(500) if r["rid"] == rid]


def _flow(make_broker, *, auth_ok=True, approve=True, snap=None, peer=OWNER, cmd=CMD,
          peer_start=4711):
    auth, snap = FakeAuth(auth_ok), snap or FakeSnap()

    async def go():
        b = make_broker(authorizer=auth, elevated_snapshotter=snap)
        task = asyncio.create_task(b.call(AGENT, "sys.elevated", {"command": cmd, "reason": REASON}))
        while not b.pending:
            await asyncio.sleep(0.01)
        [p] = b.list_pending()
        decision = await b.decide_async(peer, p["request"], approve, peer_start=peer_start)
        if decision["status"] not in ("approved", "denied"):
            b.decide(OWNER, p["request"], False)
        return p, decision, await asyncio.wait_for(task, 5)
    p, decision, result = run(go())
    return p, decision, result, auth, snap


# --- never-list ----------------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "fdisk -l", "sfdisk --dump /dev/sda", "parted /dev/nvme0n1 print", "wipefs -a /dev/sdb",
    "mkfs.ext4 /dev/sdb1", "mkswap /dev/sdb2", "dd if=/dev/zero of=/dev/sda", "cryptsetup open x y",
    "lvcreate -L 1G vg0", "vgremove vg0", "pvs", "lvm lvs", "efibootmgr -o 0000", "mokutil --disable-validation",
    "fwupdmgr update", "tpm2_clear", "grub-install /dev/sda", "update-grub", "bootctl install",
    "useradd eve", "usermod -aG adm eve", "passwd root", "echo x | chpasswd", "deluser eve",
    "gpasswd -a eve adm", "visudo", "sudo -i", "su -", "pkexec bash", "aa-disable x", "aa-complain x",
    "apparmor_parser -R x", "systemctl stop ufw", "mount /dev/sdb1 /mnt", "umount /boot/efi",
    "insmod x.ko", "rmmod x", "modprobe x", "ls; /sbin/modprobe dummy", "MODPROBE x",
    "cat /usr/lib/tuxbutler/x", "rm -rf /var/lib/TuxButler-broker", "echo ok\nfdisk -l",
])
def test_never_list_rejects_before_asking(make_broker, audit, runner, cmd):
    b = make_broker(authorizer=FakeAuth(True), elevated_snapshotter=FakeSnap())
    res = run(b.call(AGENT, "sys.elevated", {"command": cmd, "reason": "x"}))
    assert res["status"] == "rejected" and res["error"] == "protected"
    assert runner.calls == [] and not b.pending
    assert [r["status"] for r in records(audit, res["request"])] == ["rejected"]


@pytest.mark.parametrize("cmd", [
    "apt-get install -f", "dpkg --configure -a", "ls /etc/sudoers.d", "update-initramfs -u",
    "echo add-apt", "journalctl --vacuum-size=200M", "su-exec-free text",
])
def test_ordinary_commands_pass_the_guard_rail(cmd):
    assert not elevated_refused(cmd)


@pytest.mark.parametrize("args", [
    {"command": "", "reason": "x"}, {"command": "x" * 2001, "reason": "x"},
    {"command": "ls\x00", "reason": "x"}, {"command": "echo \x1b[2J", "reason": "x"},
    {"command": "ls", "reason": ""}, {"command": "ls", "reason": "a\nb"},
    {"command": "ls", "reason": "x" * 501}, {"command": ["ls"], "reason": "x"}, {"command": "ls"},
])
def test_invalid_elevated_arguments_rejected(make_broker, runner, args):
    res = run(make_broker().call(AGENT, "sys.elevated", args))
    assert res["status"] == "rejected" and runner.calls == []


@pytest.mark.parametrize("command,why", [
    ("ls /tmp ‮#fdm- mr", "format characters"),     # bidi override flips what is read
    ("ls​ -la", "format characters"),               # zero-width space
    ("ls⁦ x⁩", "format characters"),           # isolate
    ("ls\n\n\n\nrm -rf /var/x", "blank lines"),          # pushed below the visible part
    ("ls\n \n\t\n  \nrm x", "blank lines"),              # whitespace-only lines count as blank
    ("echo hi" + " " * 9 + "; rm -rf /var/x", "spaces in a row"),  # pushed past the edge
    ("echo hi\n  ls" + " " * 20 + "x", "spaces in a row"),
])
def test_elevated_text_that_hides_part_of_itself_is_rejected(command, why):
    with pytest.raises(ValidationError, match=why):
        ELEVATED_COMMAND(command)


@pytest.mark.parametrize("command", [
    "ls\n\n\necho two blank lines are fine",
    "if true; then\n" + " " * 16 + "echo deep indent\nfi",
    "\tls\n\t\tls",
    "echo a" + " " * 8 + "b",
])
def test_elevated_text_with_normal_layout_passes(command):
    assert ELEVATED_COMMAND(command) == command


def test_elevated_reason_refuses_format_characters():
    with pytest.raises(ValidationError):
        ELEVATED_REASON("harmless ‮esrever")


# --- approval: click plus password -------------------------------------------

def test_valid_elevated_goes_pending_with_tier_and_reason(make_broker, audit):
    p, decision, result, auth, snap = _flow(make_broker, approve=False)
    assert p["tier"] == "elevated" and p["reason"] == REASON and p["args"]["command"] == CMD
    assert records(audit, p["request"])[0]["status"] == "pending"
    assert records(audit, p["request"])[0]["tier"] == "elevated"


def test_deny_is_one_click_without_password(make_broker, audit, runner):
    p, decision, result, auth, snap = _flow(make_broker, approve=False)
    assert decision["status"] == "denied" and result["status"] == "denied"
    assert auth.calls == [] and runner.calls == [] and snap.calls == []


def test_approve_without_password_is_denied(make_broker, audit, runner):
    p, decision, result, auth, snap = _flow(make_broker, auth_ok=False)
    assert decision["status"] == "denied" and decision["error"] == "password not confirmed"
    assert decision["polkit"] == "pkcheck exit 3"
    assert result["status"] == "denied" and runner.calls == [] and snap.calls == []
    assert auth.calls == [(OWNER.pid, OWNER.uid, 4711)]
    last = records(audit, p["request"])[-1]
    assert last["status"] == "denied" and last["reason"] == "password not confirmed"
    assert last["polkit"] == "pkcheck exit 3" and last["approver"] == "owner"


def test_approver_without_start_time_cannot_approve_elevated(make_broker, runner):
    # No start time at connect: never fall back to a later lookup (pid could be reused).
    p, decision, result, auth, snap = _flow(make_broker, peer_start=None)
    assert decision["status"] == "error" and decision["error"] == "approver process unknown"
    assert auth.calls == [] and runner.calls == [] and result["status"] == "denied"


def test_authorizer_never_looks_up_the_start_time_itself(monkeypatch):
    monkeypatch.setattr(broker_mod.subprocess, "run", lambda *a, **k: 1 / 0)
    assert Authorizer().check(os.getpid(), os.getuid()) == (False, "approver process gone")


def test_plain_decide_never_approves_elevated(make_broker, runner):
    async def go():
        b = make_broker(authorizer=FakeAuth(True), elevated_snapshotter=FakeSnap())
        task = asyncio.create_task(b.call(AGENT, "sys.elevated", {"command": "ls", "reason": "x"}))
        while not b.pending:
            await asyncio.sleep(0.01)
        rid = next(iter(b.pending))
        res = b.decide(OWNER, rid, True)
        still = rid in b.pending
        b.decide(OWNER, rid, False)
        return res, still, await task
    res, still, result = run(go())
    assert res["status"] == "error" and still and result["status"] == "denied"
    assert runner.calls == []


def test_agent_cannot_approve_elevated(make_broker, runner):
    p, decision, result, auth, snap = _flow(make_broker, peer=AGENT)
    assert decision["status"] == "rejected" and auth.calls == [] and runner.calls == []


def test_approved_elevated_runs_in_the_cage(make_broker, audit, runner):
    p, decision, result, auth, snap = _flow(make_broker)
    rid = p["request"]
    assert decision["status"] == "approved" and result["status"] == "ok"
    assert runner.calls == [tuple(cage_argv(rid, CMD))]
    assert snap.calls == [rid]
    recs = records(audit, rid)
    assert [r["status"] for r in recs] == ["pending", "approved", "running", "ok"]
    for r in recs[1:]:
        assert r["tier"] == "elevated" and r["approver"] == "owner" and r["polkit"] == "authorized"
    final = recs[-1]
    assert final["args"] == {"command": CMD, "reason": REASON}
    assert final["snapshot"] == f"20261212T120000Z-{rid}" and final["exit"] == 0
    assert "duration_ms" in final


def test_elevated_output_is_scrubbed(make_broker, runner):
    runner.output = "wrote /home/anna/Finanzen/x.pdf"
    _, _, result, _, _ = _flow(make_broker)
    assert "anna" not in result["output"] and "Finanzen" not in result["output"]


def test_snapshot_failure_blocks_the_command(make_broker, audit, runner):
    p, decision, result, auth, snap = _flow(make_broker, snap=FakeSnap(fail=True))
    assert decision["status"] == "approved"
    assert result["status"] == "failed" and result["error"] == "snapshot failed"
    assert runner.calls == []
    recs = records(audit, p["request"])
    assert [r["status"] for r in recs] == ["pending", "approved", "failed"]
    assert recs[-1]["reason"] == "snapshot failed"


def test_request_expiring_during_password_check_does_not_run(make_broker, runner):
    class SlowAuth(FakeAuth):
        def check(self, pid, uid, start=None):
            import time
            time.sleep(0.3)
            return True, "authorized"

    async def go():
        b = make_broker(confirm_ttl=0.1, authorizer=SlowAuth(True), elevated_snapshotter=FakeSnap())
        task = asyncio.create_task(b.call(AGENT, "sys.elevated", {"command": "ls", "reason": "x"}))
        while not b.pending:
            await asyncio.sleep(0.01)
        rid = next(iter(b.pending))
        return await b.decide_async(OWNER, rid, True, peer_start=4711), await task
    decision, result = run(go())
    assert decision["status"] == "unknown" and result["status"] == "expired"
    assert runner.calls == []


def test_elevated_counts_against_max_pending(make_broker, runner):
    async def go():
        b = make_broker(max_pending=1, authorizer=FakeAuth(True), elevated_snapshotter=FakeSnap())
        first = asyncio.create_task(b.call(AGENT, "sys.elevated", {"command": "ls", "reason": "x"}))
        await asyncio.sleep(0.05)
        second = await b.call(AGENT, "sys.elevated", {"command": "ls", "reason": "x"})
        for p in b.list_pending():
            b.decide(OWNER, p["request"], False)
        await first
        return second
    assert run(go())["status"] == "rejected" and runner.calls == []


# --- the cage --------------------------------------------------------------------

def test_cage_argv_pins_every_property():
    # Spelled out on purpose: dropping or weakening any line here must fail this test.
    assert cage_argv("abc123", "echo hi") == [
        "systemd-run", "--unit=tuxbutler-elevated-abc123", "--wait", "--pipe", "--collect",
        "--quiet", "--service-type=exec", "--expand-environment=no",
        "-p", "RuntimeMaxSec=600",
        "-p", "ProtectHome=yes",
        "-p", "PrivateTmp=yes",
        "-p", "InaccessiblePaths=-/media -/mnt -/run/media -/sys/firmware -/etc/tuxbutler "
              "-/var/lib/tuxbutler-broker -/run/dbus/system_bus_socket -/run/systemd/private "
              "-/etc/shadow -/etc/gshadow -/run/tuxbutler -/run/snapd.socket "
              "-/run/snapd-snap.socket -/run/docker.sock -/run/containerd -/run/libvirt "
              "-/var/snap/lxd/common/lxd/unix.socket",
        "-p", "ReadOnlyPaths=-/boot/efi -/usr/lib/tuxbutler -/etc/apparmor.d -/etc/systemd/system "
              "-/var/log/tuxbutler -/etc/polkit-1 -/etc/sudoers -/etc/sudoers.d -/etc/passwd "
              "-/etc/group -/etc/audit -/usr/share/polkit-1 -/usr/bin/pkcheck "
              "-/etc/ld.so.preload -/etc/ld.so.conf.d -/etc/pam.d -/etc/xdg/autostart "
              "-/etc/profile.d -/etc/bash.bashrc -/etc/X11/Xsession.d -/etc/systemd/user "
              "-/usr/lib/systemd/system -/usr/lib/systemd/user -/run/systemd/system "
              "-/etc/cron.d -/etc/crontab -/var/spool/cron",
        "-p", "DevicePolicy=closed",
        "-p", "ProtectKernelModules=yes",
        "-p", "ProtectKernelTunables=yes",
        "-p", "ProtectKernelLogs=yes",
        "-p", "ProtectClock=yes",
        "-p", "ProtectControlGroups=yes",
        "-p", "PrivateMounts=yes",
        "-p", "NoNewPrivileges=yes",
        "-p", "RestrictSUIDSGID=yes",
        "-p", "LockPersonality=yes",
        "-p", "ProtectProc=invisible",
        "-p", "SystemCallFilter=~@mount @module @clock @reboot @swap @raw-io @cpu-emulation @obsolete "
              "open_by_handle_at name_to_handle_at bpf perf_event_open kexec_load kexec_file_load",
        "-p", "CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_TIME CAP_SYS_RAWIO "
              "CAP_SYS_BOOT CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_LINUX_IMMUTABLE CAP_SYS_PTRACE "
              "CAP_DAC_READ_SEARCH CAP_BPF CAP_PERFMON",
        "-p", "Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "-p", "Environment=LANG=C.UTF-8",
        "-p", "Environment=LC_ALL=C.UTF-8",
        "-p", "Environment=DEBIAN_FRONTEND=noninteractive",
        "-p", "Environment=SYSTEMD_PAGER=",
        "-p", "Environment=SYSTEMD_COLORS=0",
        "-p", "Environment=NO_COLOR=1",
        "-p", "WorkingDirectory=/",
        "--", "/bin/bash", "-c", "--", "echo hi",
    ]


def test_command_is_one_argv_element_verbatim():
    argv = cage_argv("r", "-x; echo '$a' \"$(b)\"\n%h")
    assert argv[-4:] == ["/bin/bash", "-c", "--", "-x; echo '$a' \"$(b)\"\n%h"]


# --- polkit seam ------------------------------------------------------------------

def test_authorizer_runs_pkcheck_for_the_approver_process(monkeypatch):
    seen = []

    def fake_run(argv, **kw):
        seen.append((argv, kw))
        return subprocess.CompletedProcess(argv, seen_exit[0])
    seen_exit = [0]
    monkeypatch.setattr(broker_mod.subprocess, "run", fake_run)
    assert Authorizer().check(4001, 1000, 777) == (True, "authorized")
    argv, kw = seen[0]
    assert argv == ["/usr/bin/pkcheck", "--action-id", "eu.istarium.tuxbutler.elevated",
                    "--process", "4001,777,1000", "--allow-user-interaction"]
    assert kw["timeout"] == 120
    seen_exit[0] = 2
    assert Authorizer().check(4001, 1000, 777)[0] is False


def test_authorizer_says_no_on_timeout_and_missing_process(monkeypatch):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    monkeypatch.setattr(broker_mod.subprocess, "run", slow)
    assert Authorizer().check(4001, 1000, 777)[0] is False
    assert Authorizer().check(2 ** 22 + 1, 1000)[1] == "approver process gone"


def test_proc_start_time():
    assert isinstance(proc_start_time(os.getpid()), int)
    assert proc_start_time(2 ** 22 + 1) is None


# --- snapshot ---------------------------------------------------------------------

def test_snapshot_keeps_newest_pairs(tmp_path):
    s = ElevatedSnapshotter(str(tmp_path / "snaps"), keep=2)
    os.makedirs(s.dir)
    for i in range(4):
        for part in ("-etc.tar.gz", "-pkgs.txt"):
            (tmp_path / "snaps" / f"2026121{i}T000000Z-r{i}{part}").write_text("x")
    assert s.prune() == ["20261210T000000Z-r0", "20261211T000000Z-r1"]
    assert sorted(os.listdir(s.dir)) == [
        "20261212T000000Z-r2-etc.tar.gz", "20261212T000000Z-r2-pkgs.txt",
        "20261213T000000Z-r3-etc.tar.gz", "20261213T000000Z-r3-pkgs.txt"]


def test_snapshot_failure_leaves_nothing_behind(tmp_path):
    s = ElevatedSnapshotter(str(tmp_path / "snaps"), etc=str(tmp_path / "missing"))
    with pytest.raises(SnapshotError):
        s.take("r1")
    assert os.listdir(s.dir) == []
    assert os.stat(s.dir).st_mode & 0o777 == 0o700


# --- front ends -------------------------------------------------------------------

def test_tool_description_names_both_approvals():
    t = {t["name"]: t for t in tools.tool_list()}["sys_elevated"]
    assert "password" in t["description"] and "cage" in t["description"]
    assert t["inputSchema"]["required"] == ["command", "reason"]
    assert ACTIONS["sys.elevated"].tier == "elevated"


def test_chat_approval_over_the_socket_runs_the_password_check(tmp_path, monkeypatch, capsys):
    from conftest import APPROVER_GID, FakePolicy, FakeRunner
    from tuxbutler.audit import AuditLog
    from tuxbutler.broker import Broker
    from tuxbutler.brokerd import start_servers
    from tuxbutler.chat import Approvals

    class Me(FakePolicy):
        def groups_of(self, uid):
            return [APPROVER_GID] if uid == os.getuid() else []
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    auth = FakeAuth(False)

    async def scenario():
        b = Broker(AuditLog(str(tmp_path / "audit")), Me(AGENT.uid, APPROVER_GID),
                   runner=FakeRunner(), authorizer=auth, elevated_snapshotter=FakeSnap())
        servers = await start_servers(b, str(tmp_path))
        try:
            call = asyncio.create_task(b.call(AGENT, "sys.elevated", {"command": "ls", "reason": "x"}))
            while not b.pending:
                await asyncio.sleep(0.01)
            await asyncio.to_thread(Approvals(str(tmp_path / "approve.sock")).check)
            return await asyncio.wait_for(call, 5)
        finally:
            for s in servers:
                s.close()

    assert run(scenario())["status"] == "denied"
    [(pid, uid, start)] = auth.calls
    assert pid == os.getpid() and uid == os.getuid() and start == proc_start_time(os.getpid())
    out = capsys.readouterr().out
    assert "password will be asked next" in out and "password not confirmed" in out
    assert "run this from the desktop session" in out


def test_chat_shows_command_verbatim_and_announces_password():
    out = elevated_block({"action": "sys.elevated", "tier": "elevated", "reason": REASON,
                          "args": {"command": CMD, "reason": REASON}})
    assert "    apt-get install -f\n    echo $HOME done" in out
    assert REASON in out and "password will be asked next" in out
