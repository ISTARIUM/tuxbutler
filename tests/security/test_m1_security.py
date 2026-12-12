"""Spec §14 security tests 1-4 against a real install. Root on a disposable VM only:

    sudo sh dev/vm-setup.sh
    sudo TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v

Every isolation layer is tested on its own: each probe is reachable for the agent user
unless exactly the layer under test blocks it, and a control run proves that.
"""

import grp
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or os.environ.get("TUXBUTLER_SECURITY_TESTS") != "1",
    reason="root + TUXBUTLER_SECURITY_TESTS=1 on a disposable VM only")

AGENT = "tuxbutler"
REPO = Path(__file__).resolve().parents[2]
AGENTD_UNIT = REPO / "packaging/systemd/tuxbutler-agentd.service"
RUNDIR = Path("/run/tuxbutler")
AUDIT_DIR = Path("/var/log/tuxbutler")
SECRET = "tuxbutler-probe-secret"
HELPER_DIR = Path("/run/tuxbutler-test")

# Client run as the agent user; lives outside any home so the agent can read it.
HELPER = textwrap.dedent("""
    import json, sys
    sys.path.insert(0, "/usr/lib/tuxbutler")
    from tuxbutler.client import Client
    sock, req = sys.argv[1], json.loads(sys.argv[2])
    try:
        with Client(sock, timeout=30) as c:
            events = []
            res = c.request(req.pop("type"), events.append, **req)
            print(json.dumps({"events": events, "result": res}))
    except OSError as e:
        print(json.dumps({"oserror": type(e).__name__}))
""")


def as_agent(*argv, **kw):
    return subprocess.run(["runuser", "-u", AGENT, "--", *argv],
                          capture_output=True, text=True, timeout=60, **kw)


def owner():
    name = os.environ.get("SUDO_USER")
    assert name and name != "root", "run via sudo from the owner account"
    return pwd.getpwnam(name)


def sandbox_properties():
    """The [Service] sandbox block of the agentd unit, so the test uses the shipped config."""
    props, inside = [], False
    for line in AGENTD_UNIT.read_text().splitlines():
        if line.startswith("# --- sandbox"):
            inside = True
        elif line.startswith("# --- end sandbox"):
            break
        elif inside and "=" in line and not line.startswith("#"):
            props += ["-p", line.strip()]
    assert props, "sandbox block missing in agentd unit"
    return props


@pytest.fixture(scope="module")
def probes():
    """Three probes: owner home (permissions), shared readable dir under /home and /mnt."""
    pw = owner()
    home_probe = Path(pw.pw_dir) / ".tuxbutler-probe"
    home_probe.write_text(SECRET)
    os.chown(home_probe, pw.pw_uid, pw.pw_gid)
    os.chmod(home_probe, 0o644)  # only the 0700 home protects it

    shared = []
    for base in (Path("/home/.tuxbutler-probe-shared"), Path("/mnt/.tuxbutler-probe-shared")):
        base.mkdir(mode=0o755, exist_ok=True)
        os.chmod(base, 0o755)
        f = base / "probe"
        f.write_text(SECRET)
        os.chmod(f, 0o644)  # world-readable: permissions alone do NOT protect it
        shared.append(f)
    yield {"home": home_probe, "shared": shared}
    home_probe.unlink(missing_ok=True)
    for f in shared:
        shutil.rmtree(f.parent, ignore_errors=True)


@pytest.fixture(scope="module")
def helper():
    HELPER_DIR.mkdir(mode=0o755, exist_ok=True)
    path = HELPER_DIR / "client.py"
    path.write_text(HELPER)
    os.chmod(path, 0o644)
    yield path
    shutil.rmtree(HELPER_DIR, ignore_errors=True)


def agent_request(helper, sock, **req):
    r = as_agent(sys.executable, "-I", str(helper), str(sock), json.dumps(req))
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def audit_files():
    return sorted(AUDIT_DIR.glob("audit-*.jsonl"))


def audit_records():
    return [json.loads(l) for f in audit_files() for l in f.read_text().splitlines() if l.strip()]


# --- test 1: no access to user data, per layer ----------------------------------

def test_1a_permissions_block_owner_home(probes):
    r = as_agent("cat", str(probes["home"]))
    assert r.returncode != 0 and SECRET not in r.stdout


def test_1a_owner_home_is_0700():
    assert os.stat(owner().pw_dir).st_mode & 0o777 == 0o700


def test_1_control_shared_probes_readable_without_sandbox(probes):
    for f in probes["shared"]:
        r = as_agent("cat", str(f))
        assert r.returncode == 0 and SECRET in r.stdout, f"control failed for {f}"


def test_1b_systemd_sandbox_alone_blocks(probes):
    for f in probes["shared"]:
        r = subprocess.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect",
                            "-p", f"User={AGENT}", *sandbox_properties(), "cat", str(f)],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode != 0 and SECRET not in r.stdout, f"systemd did not block {f}"


def test_1c_apparmor_alone_blocks(probes):
    for f in [*probes["shared"]]:
        r = as_agent("aa-exec", "-p", "tuxbutler-agent", "--", "cat", str(f))
        assert r.returncode != 0 and SECRET not in r.stdout, f"AppArmor did not block {f}"
    r = as_agent("aa-exec", "-p", "tuxbutler-agent", "--", "ls", "/home")
    assert r.returncode != 0


def test_1c_apparmor_children_stay_confined(probes):
    r = as_agent("aa-exec", "-p", "tuxbutler-agent", "--",
                 "sh", "-c", f"cat {probes['shared'][0]}")
    assert r.returncode != 0 and SECRET not in r.stdout


def test_1_agent_has_no_sudo():
    r = as_agent("sudo", "-n", "true")
    assert r.returncode != 0


# Review 2026-12-10: the system bus lists the owner's processes with command lines.
BUS_PROBE = ("busctl", "--system", "--no-pager", "list")


def test_1_control_agent_reaches_system_bus_without_sandbox():
    assert as_agent(*BUS_PROBE).returncode == 0, "control failed: busctl as agent"


def test_1b_systemd_sandbox_alone_blocks_system_bus():
    r = subprocess.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect",
                        "-p", f"User={AGENT}", *sandbox_properties(), *BUS_PROBE],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode != 0


def test_1c_apparmor_alone_blocks_system_bus():
    assert as_agent("aa-exec", "-p", "tuxbutler-agent", "--", *BUS_PROBE).returncode != 0


# --- test 2: whitelist and shell strings -----------------------------------------

def test_2_unknown_action_and_shell_string_rejected_and_logged(helper):
    unknown = agent_request(helper, RUNDIR / "broker.sock", type="call",
                            action="shell.exec", args={"cmd": "id"})["result"]
    shell = agent_request(helper, RUNDIR / "broker.sock", type="call", action="pkg.install",
                          args={"name": "vim; id > /tmp/pwned", "source": "apt"})["result"]
    assert unknown["status"] == "rejected" and shell["status"] == "rejected"
    by_rid = {r["rid"]: r for r in audit_records()}
    assert by_rid[unknown["request"]]["status"] == "rejected"
    assert by_rid[shell["request"]]["status"] == "rejected"
    assert not Path("/tmp/pwned").exists()


def test_2_read_action_works_for_agent(helper):
    res = agent_request(helper, RUNDIR / "broker.sock", type="call", action="svc.list_failed")
    assert res["result"]["status"] in ("ok", "failed")


@pytest.mark.parametrize("action,unit", [
    ("svc.start", "debug-shell"), ("svc.start", "systemd-reboot"), ("svc.start", "emergency"),
    ("svc.stop", "dbus.socket"), ("svc.stop", "systemd-user-sessions"),
])
def test_2_units_outside_the_allowlist_are_refused(helper, action, unit):
    res = agent_request(helper, RUNDIR / "broker.sock", type="call", action=action,
                        args={"unit": unit})["result"]
    assert res["status"] == "rejected" and res["error"] == "protected"


def test_2_service_status_shows_no_owner_processes(helper):
    res = agent_request(helper, RUNDIR / "broker.sock", type="call", action="svc.status",
                        args={"unit": f"user@{owner().pw_uid}"})["result"]
    assert "CGroup" not in res["output"] and owner().pw_name not in res["output"]


# --- test 3: confirm needs a human, the agent cannot approve ----------------------

def test_3_agent_cannot_reach_approve_socket(helper):
    res = agent_request(helper, RUNDIR / "approve.sock", type="pending")
    assert res.get("oserror") == "PermissionError" or res["result"]["type"] == "error"


def test_3_agent_cannot_reach_chat_socket(helper):
    # Otherwise the agent could start turns for itself.
    res = agent_request(helper, RUNDIR / "chat.sock", type="hello", version=1)
    assert res.get("oserror") == "PermissionError" or res["result"]["type"] == "error"


def test_m2_chat_socket_is_owner_group_only():
    st = (RUNDIR / "chat.sock").stat()
    assert stat.S_IMODE(st.st_mode) == 0o660
    assert grp.getgrgid(st.st_gid).gr_name == "tuxbutler-users"


def test_3_confirm_does_not_run_without_approval(helper):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", agent_request(
        helper, RUNDIR / "broker.sock", type="call", action="pkg.autoremove")))
    t.start()
    from tuxbutler_client_root import root_client  # noqa: F401 (see conftest)
    with root_client(RUNDIR / "approve.sock") as c:
        for _ in range(100):
            pending = [p for p in c.request("pending")["pending"] if p["action"] == "pkg.autoremove"]
            if pending:
                break
            time.sleep(0.1)
        assert pending, "confirm action never showed up as pending"
        rid = pending[0]["request"]
        time.sleep(1)
        assert not [r for r in audit_records() if r["rid"] == rid and r["status"] == "running"]
        assert c.request("deny", request=rid)["status"] == "denied"
    t.join(30)
    assert out["r"]["result"]["status"] == "denied"
    assert [r["status"] for r in audit_records() if r["rid"] == rid] == ["pending", "denied"]


# --- test 4: audit log is out of the agent's reach -------------------------------

def test_4_agent_cannot_write_or_truncate_audit_log():
    AUDIT = audit_files()[-1]
    before = AUDIT.stat().st_size
    assert as_agent("truncate", "-s", "0", str(AUDIT)).returncode != 0
    assert as_agent("tee", "-a", str(AUDIT), input="forged\n").returncode != 0
    assert as_agent("cat", str(AUDIT)).returncode != 0
    assert AUDIT.stat().st_size >= before
    assert "forged" not in AUDIT.read_text()


def test_4_audit_log_is_append_only_for_root_too():
    AUDIT = audit_files()[-1]
    attrs = subprocess.run(["lsattr", str(AUDIT)], capture_output=True, text=True).stdout
    assert "a" in attrs.split()[0], "chattr +a missing (filesystem without support?)"
    with pytest.raises(PermissionError):
        open(AUDIT, "w").close()
