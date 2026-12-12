"""The agent never reaches the owner's display (concept-butler §5 point 2), as root on a
real install with a running desktop session:

    sudo TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v

X11 has no isolation between clients: whoever connects can read keys and fake clicks,
also on the app's Allow button. AppArmor alone has to stop the agent here, since abstract
sockets are not hidden by PrivateTmp. Each probe has a control: without the profile the
agent user does connect, so the profile is what blocks it.
"""

import os
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or os.environ.get("TUXBUTLER_SECURITY_TESTS") != "1",
    reason="root + TUXBUTLER_SECURITY_TESTS=1 on a disposable VM only")

AGENT = "tuxbutler"
X11_DIR = Path("/tmp/.X11-unix")
# Exit 0 = connected, 1 = refused (prints the error). Only connects, never speaks X11.
PROBE = ("import socket, sys\n"
         "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
         "try:\n"
         "    s.connect(sys.argv[1].replace('@', '\\0', 1) if sys.argv[1].startswith('@') else sys.argv[1])\n"
         "except OSError as e:\n"
         "    print(type(e).__name__, e)\n"
         "    sys.exit(1)\n"
         "print('connected')\n")


def probe(addr: str, confined: bool) -> subprocess.CompletedProcess:
    cage = ["aa-exec", "-p", "tuxbutler-agent", "--"] if confined else []
    return subprocess.run(["runuser", "-u", AGENT, "--", *cage, "python3", "-I", "-c", PROBE, addr],
                          capture_output=True, text=True, timeout=60, cwd="/")


def path_socket() -> str:
    socks = sorted(p for p in X11_DIR.glob("X*") if p.is_socket()) if X11_DIR.is_dir() else []
    if not socks:
        pytest.skip("no X11 path socket (no Xorg/Xwayland running)")
    return str(socks[0])


def abstract_socket() -> str:
    names = re.findall(r"(@/tmp/\.X11-unix/X\d+)\s*$", Path("/proc/net/unix").read_text(), re.M)
    if not names:
        pytest.skip("no abstract X11 socket listening")
    return sorted(set(names))[0]


def test_display_control_agent_reaches_x11_path_socket_without_profile():
    r = probe(path_socket(), confined=False)
    assert r.returncode == 0, f"control failed: {r.stdout}{r.stderr}"


def test_display_apparmor_blocks_x11_path_socket():
    r = probe(path_socket(), confined=True)
    assert r.returncode != 0 and "connected" not in r.stdout


def test_display_control_agent_reaches_abstract_x11_socket_without_profile():
    r = probe(abstract_socket(), confined=False)
    assert r.returncode == 0, f"control failed: {r.stdout}{r.stderr}"


def test_display_apparmor_blocks_abstract_x11_socket():
    r = probe(abstract_socket(), confined=True)
    assert r.returncode != 0 and "connected" not in r.stdout
