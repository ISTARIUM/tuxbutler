"""Recipe trust boundaries on a real install (docs/rezepte.md). Root on a disposable VM only:

    sudo TUXBUTLER_SECURITY_TESTS=1 python3 -m pytest tests/security -v

The Edge recipe gives Microsoft's key to one source only (`Signed-By`). A key in
/etc/apt/trusted.gpg.d would make apt trust it for every source on the machine.
"""

import base64
import os
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or os.environ.get("TUXBUTLER_SECURITY_TESTS") != "1",
    reason="root + TUXBUTLER_SECURITY_TESTS=1 on a disposable VM only")

TRUSTED_DIR = Path("/etc/apt/trusted.gpg.d")
# "Microsoft (Release signing)", BC528686B50D79E339D3721CEB3E94ADBE1229CF: its long key id
# sits in the issuer subpackets of the key's own signatures.
MICROSOFT_KEY_ID = bytes.fromhex("EB3E94ADBE1229CF")
MICROSOFT_FINGERPRINT = bytes.fromhex("BC528686B50D79E339D3721CEB3E94ADBE1229CF")


def _edge_installed() -> bool:
    r = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "microsoft-edge-stable"],
                       capture_output=True, text=True, timeout=30)
    return r.returncode == 0 and r.stdout.startswith("ii")


def _binary(data: bytes) -> bytes:
    """Armored keys decoded (body lines only), binary keys as they are."""
    if b"-----BEGIN PGP" not in data:
        return data
    body = data.decode("ascii", "replace").split("\n\n", 1)[-1]
    b64 = "".join(l.strip() for l in body.splitlines()
                  if l.strip() and not l.startswith(("=", "-----")))
    try:
        return base64.b64decode(b64)
    except ValueError:
        return b""


def _microsoft_files() -> list[str]:
    found = []
    for f in sorted(TRUSTED_DIR.iterdir()) if TRUSTED_DIR.is_dir() else ():
        if re.search(r"microsoft", f.name, re.I):
            found.append(f.name)
            continue
        if not f.is_file():
            continue
        raw = _binary(f.read_bytes()[:1024 * 1024])
        if MICROSOFT_KEY_ID in raw or MICROSOFT_FINGERPRINT in raw:
            found.append(f.name)
    return found


def test_microsoft_key_is_not_trusted_for_every_source():
    if not _edge_installed():
        pytest.skip("Microsoft Edge (apt) is not installed")
    assert _microsoft_files() == [], (
        f"{TRUSTED_DIR} holds a Microsoft key: apt trusts it for every source, not only "
        "microsoft-edge.sources")
