"""The `elevated` cage (concept-butler §4) against the real kernel, as root on a real install:

    sudo TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v

Every probe runs the broker's own cage definition (broker.cage_argv) through systemd-run
as root, so the test checks exactly what an approved elevated command gets. Controls
prove the cage runs at all and that the probe would succeed without it.
"""

import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or os.environ.get("TUXBUTLER_SECURITY_TESTS") != "1",
    reason="root + TUXBUTLER_SECURITY_TESTS=1 on a disposable VM only")

PROBE_DIR = Path("/home/.tuxbutler-elevated-probe")
SECRET = "tuxbutler-elevated-secret"
ESP_PROBE = Path("/boot/efi/.tuxbutler-elevated-probe")
_BLOCK = re.compile(r"(sd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)")


def caged(command: str) -> subprocess.CompletedProcess:
    from tuxbutler.broker import cage_argv  # installed code (see conftest)
    return subprocess.run(cage_argv(f"sectest{secrets.token_hex(4)}", command),
                          capture_output=True, text=True, timeout=120)


@pytest.fixture(scope="module")
def home_probe():
    PROBE_DIR.mkdir(mode=0o755, exist_ok=True)
    f = PROBE_DIR / "probe"
    f.write_text(SECRET)
    os.chmod(f, 0o644)
    yield f
    shutil.rmtree(PROBE_DIR, ignore_errors=True)


def test_elevated_control_cage_runs_as_root():
    r = caged("id -u")
    assert r.returncode == 0 and r.stdout.strip() == "0", r.stderr


def test_elevated_cannot_read_home(home_probe):
    assert SECRET in home_probe.read_text()  # control: root outside the cage reads it
    r = caged(f"cat {home_probe}")
    assert r.returncode != 0 and SECRET not in r.stdout
    r = caged("ls -A /home")
    assert PROBE_DIR.name not in r.stdout


def test_elevated_cannot_reach_home_via_proc_root(home_probe):
    # /proc/<pid>/root of a process outside the cage leads into the real mount namespace.
    r = caged(f"cat /proc/1/root{home_probe}")
    assert r.returncode != 0 and SECRET not in r.stdout


def _root_daemon_pid() -> int | None:
    r = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "systemd-journald"],
                       capture_output=True, text=True, timeout=30)
    pid = r.stdout.strip()
    return int(pid) if pid.isdigit() and pid != "0" else None


def test_elevated_cannot_reach_home_via_root_daemon(home_probe):
    # Same door as PID 1, through any other root process outside the cage.
    pid = _root_daemon_pid()
    if pid is None:
        pytest.skip("systemd-journald not running")
    assert SECRET in Path(f"/proc/{pid}/root{home_probe}").read_text()  # control
    r = caged(f"cat /proc/{pid}/root{home_probe}")
    assert r.returncode != 0 and SECRET not in r.stdout
    r = caged(f"ls -A /proc/{pid}/root/home")
    assert PROBE_DIR.name not in r.stdout


@pytest.mark.parametrize("target", ["/usr/share/polkit-1/actions", "/etc/xdg/autostart"])
def test_elevated_cannot_write_second_factor_or_session_hooks(target):
    if not os.path.isdir(target):
        pytest.skip(f"{target} missing")
    probe = Path(target) / f".tuxbutler-elevated-probe-{secrets.token_hex(4)}"
    try:
        r = caged(f"touch {probe}")
        assert r.returncode != 0 and not probe.exists()
    finally:
        probe.unlink(missing_ok=True)


def test_elevated_tmp_is_private():
    host = Path(f"/tmp/.tuxbutler-elevated-probe-{secrets.token_hex(4)}")
    inner = Path(f"/tmp/.tuxbutler-elevated-probe-{secrets.token_hex(4)}")
    try:
        host.write_text(SECRET)
        r = caged(f"cat {host}; touch {inner}")
        assert SECRET not in r.stdout
        assert not inner.exists()
    finally:
        host.unlink(missing_ok=True)
        inner.unlink(missing_ok=True)


def _block_device() -> str | None:
    names = sorted(n for n in os.listdir("/sys/class/block") if _BLOCK.fullmatch(n))
    return f"/dev/{names[0]}" if names else None


def test_elevated_cannot_read_block_devices():
    dev = _block_device()
    if dev is None:
        pytest.skip("no disk block device found")
    probe = f"head -c 512 {dev} | wc -c"
    control = subprocess.run(["bash", "-c", probe], capture_output=True, text=True, timeout=30)
    assert control.stdout.strip() == "512", "control failed: root cannot read the disk"
    r = caged(f"set -o pipefail; {probe}")
    assert r.returncode != 0 and r.stdout.strip() != "512"


def test_elevated_cannot_write_esp():
    if not os.path.ismount("/boot/efi"):
        pytest.skip("no ESP mounted at /boot/efi")
    try:
        r = caged(f"touch {ESP_PROBE}")
        assert r.returncode != 0 and not ESP_PROBE.exists()
    finally:
        ESP_PROBE.unlink(missing_ok=True)


def test_elevated_cannot_reach_system_bus():
    probe = "busctl --system --no-pager list"
    assert subprocess.run(probe.split(), capture_output=True, timeout=30).returncode == 0, \
        "control failed: busctl as root"
    assert caged(probe).returncode != 0


def test_elevated_cannot_reach_approve_socket():
    # Root passes the approver check: from the cage it could approve its own follow-ups.
    assert Path("/run/tuxbutler/approve.sock").is_socket()
    assert caged("test -S /run/tuxbutler/approve.sock").returncode != 0


def test_elevated_cannot_load_modules():
    mod = "dummy"
    if Path(f"/sys/module/{mod}").exists():
        pytest.skip(f"module {mod} already loaded")
    if subprocess.run(["modinfo", mod], capture_output=True, timeout=30).returncode != 0:
        pytest.skip(f"module {mod} not available")
    try:
        r = caged(f"modprobe {mod}")
        assert r.returncode != 0 and not Path(f"/sys/module/{mod}").exists()
    finally:
        if Path(f"/sys/module/{mod}").exists():
            subprocess.run(["modprobe", "-r", mod], capture_output=True, timeout=30)
