"""Self-update from the latest signed release (spec §12.1). Root side only, never the agent.

Source is fixed in code: the newest entry of the GitLab release list of mymuc/tuxbutler (the
list stays public while the repository is members-only; the permalink does not). A release is a
`git archive` tarball plus an SSH signature (`ssh-keygen -Y sign`, namespace
`tuxbutler-release`). It is verified against the signers file that is INSTALLED now, so a
new release can only change the key if the old key signed it. No key, no ssh-keygen: no
update, never a fallback to unsigned.

Flow: check -> download -> verify -> extract safely -> back up -> install with the new
tree's dev/install-files.sh -> restart -> post-check (security tests of the new tree) ->
keep, or restore the backup. Result goes to the audit log and to STATUS_PATH, which the
owner's chat and app read for a one-time notice.

Everything this module needs is imported up front: the install replaces the package
directory this code runs from, a late import would load the new (or a half-copied) file.
"""

from __future__ import annotations

import contextlib
import fcntl
import glob
import grp
import importlib.util
import json
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import __version__
from .audit import AuditLog
from .executor import SAFE_ENV, SAFE_PATH

# --- fixed source and trust -------------------------------------------------------------
RELEASE_API = ("https://gitlab.com/api/v4/projects/mymuc%2Ftuxbutler/releases"
               "?order_by=released_at&sort=desc&per_page=1")
NAMESPACE = "tuxbutler-release"
PRINCIPAL = "release@istarium"
SIGNERS = "/etc/tuxbutler/release-signers"
AUTOUPDATE_FLAG = "/etc/tuxbutler/autoupdate"

# --- places -----------------------------------------------------------------------------
CACHE_DIR = "/var/cache/tuxbutler/update"
LOCK_PATH = "/var/cache/tuxbutler/update.lock"
# Not in the agent home (/var/lib/tuxbutler, 0700 agent-owned): the owner must read it and
# the agent must not be able to replace it.
STATUS_PATH = "/var/lib/tuxbutler-update/status.json"
AUDIT_DIR = "/var/log/tuxbutler"
DEV_OWNER_FILE = "/var/lib/tuxbutler-dev/owner"
OWNER_GROUP = "tuxbutler-users"

# --- limits -----------------------------------------------------------------------------
HTTP_TIMEOUT = 30
MAX_API = 1024 * 1024
MAX_TARBALL = 20 * 1024 * 1024
MAX_SIG = 64 * 1024
MAX_UNPACKED = 100 * 1024 * 1024
MAX_MEMBERS = 5000
CMD_TIMEOUT = 600
# Restarting the broker waits for a running apt (its TimeoutStopSec is 3700 s).
RESTART_TIMEOUT = 3800
CHECK_TIMEOUT = 1200

SERVICES = ("tuxbutler-brokerd.service", "tuxbutler-agentd.socket", "tuxbutler-agentd.service")
MUST_BE_ACTIVE = ("tuxbutler-brokerd.service", "tuxbutler-agentd.socket")
# Files the install writes outside /usr/lib/tuxbutler (relative to the root). Backed up
# before and put back on a rollback; files a failed release added are removed again.
MANAGED = (
    "etc/systemd/system/tuxbutler-*.service",
    "etc/systemd/system/tuxbutler-*.socket",
    "etc/systemd/system/tuxbutler-*.timer",
    "etc/apparmor.d/tuxbutler-*",
    "etc/audit/rules.d/tuxbutler*.rules",
    "usr/share/polkit-1/actions/eu.istarium.tuxbutler.*",
    "usr/share/applications/eu.istarium.tuxbutler*.desktop",
    "usr/share/icons/hicolor/scalable/apps/eu.istarium.tuxbutler.svg",
    "usr/local/bin/tuxbutler*",
    "etc/tuxbutler/release-signers",
)
NOTIFY_RESULTS = ("updated", "rolled_back", "failed")

Command = Callable[[list, int], "tuple[int, str]"]


class UpdateError(Exception):
    """Ends an update attempt; the message is the reason the owner reads."""


class Refused(UpdateError):
    """No way to verify a release on this machine (no key, no ssh-keygen): never update."""


# --- versions ---------------------------------------------------------------------------
_VERSION = re.compile(r"v?(\d+(?:\.\d+){0,3})(?:(a|b|rc)(\d+))?")
_PRE_RANK = {"a": 0, "b": 1, "rc": 2, None: 3}  # a final release sorts after its pre-releases


def parse_version(text) -> tuple:
    """`0.1.0a1`, `v1.2`, `1.0rc2` -> comparable key. ValueError for anything else."""
    if not isinstance(text, str):
        raise ValueError("version must be a string")
    m = _VERSION.fullmatch(text.strip())
    if not m:
        raise ValueError(f"not a version: {text!r}")
    release = [int(x) for x in m.group(1).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()  # 1.0 == 1.0.0
    return (tuple(release), _PRE_RANK[m.group(2)], int(m.group(3) or 0))


def plain_version(text: str) -> str:
    """Tag -> version string (`v0.1.0a2` -> `0.1.0a2`), validated."""
    parse_version(text)
    return text.strip().removeprefix("v")


def is_newer(candidate: str, installed: str) -> bool:
    return parse_version(candidate) > parse_version(installed)


# --- signatures -------------------------------------------------------------------------
def signer_lines(path: str = SIGNERS) -> list[str]:
    """Key lines of an allowed_signers file (comments and blank lines dropped). Empty if absent."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read(MAX_API)
    except (FileNotFoundError, NotADirectoryError):
        return []
    return [l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]


def ssh_keygen() -> str | None:
    return shutil.which("ssh-keygen", path=SAFE_PATH)


def check_signers(path: str = SIGNERS, keygen: str | None = None) -> str:
    """Path of ssh-keygen if an update could be verified at all; UpdateError otherwise."""
    if not signer_lines(path):
        raise Refused(f"no release key in {path} yet: updates stay off until releases are signed")
    if os.geteuid() == 0:
        st = os.stat(path)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise Refused(f"{path} must be owned by root and not writable by others")
    keygen = keygen or ssh_keygen()
    if not keygen:
        raise Refused("ssh-keygen not found (package openssh-client): cannot verify releases")
    return keygen


def verify_signature(data_path: str, sig_path: str, signers: str = SIGNERS,
                     keygen: str | None = None) -> None:
    keygen = check_signers(signers, keygen)
    with open(data_path, "rb") as data:
        try:
            r = subprocess.run([keygen, "-Y", "verify", "-f", signers, "-I", PRINCIPAL,
                                "-n", NAMESPACE, "-s", sig_path],
                               stdin=data, capture_output=True, env=SAFE_ENV, cwd="/",
                               timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise UpdateError(f"signature check did not run: {type(e).__name__}") from e
    if r.returncode != 0:
        raise UpdateError("signature check failed: the release is not signed by the release key")


# --- release discovery ------------------------------------------------------------------
class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError(f"redirect to a non-https address refused: {newurl[:100]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirect)


def fetch(url: str, cap: int) -> bytes:
    """GET over https only, at most `cap` bytes, with timeout."""
    if not isinstance(url, str) or not url.lower().startswith("https://"):
        raise UpdateError(f"refused: not an https address: {str(url)[:100]}")
    req = urllib.request.Request(url, headers={"User-Agent": f"tuxbutler/{__version__}"})
    try:
        with _OPENER.open(req, timeout=HTTP_TIMEOUT) as resp:
            if not resp.geturl().lower().startswith("https://"):
                raise UpdateError("refused: answer did not come over https")
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > cap:
                raise UpdateError(f"download larger than {cap} bytes")
            data = resp.read(cap + 1)
    except urllib.error.HTTPError as e:
        raise UpdateError(f"release source answered HTTP {e.code}") from e
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise UpdateError(f"release source not reachable: {getattr(e, 'reason', e)}") from e
    if len(data) > cap:
        raise UpdateError(f"download larger than {cap} bytes")
    return data


@dataclass(frozen=True)
class Release:
    tag: str
    version: str
    tarball_url: str
    sig_url: str

    @property
    def tarball_name(self) -> str:
        return f"tuxbutler-{self.version}.tar.gz"


def parse_release(data) -> Release:
    """The latest-release JSON of the GitLab API -> Release. Only the two assets named
    exactly after the tag's version count; anything else in the release is ignored."""
    if not isinstance(data, dict) or not isinstance(data.get("tag_name"), str):
        raise UpdateError("release answer without tag")
    tag = data["tag_name"]
    try:
        version = plain_version(tag)
    except ValueError as e:
        raise UpdateError(f"release tag is not a version: {tag[:50]!r}") from e
    want = f"tuxbutler-{version}.tar.gz"
    links = (data.get("assets") or {}).get("links") if isinstance(data.get("assets"), dict) else None
    urls: dict[str, str] = {}
    for link in links if isinstance(links, list) else []:
        if not isinstance(link, dict) or link.get("name") not in (want, want + ".sig"):
            continue
        url = link.get("url")
        if not isinstance(url, str) or not url.lower().startswith("https://"):
            raise UpdateError(f"release asset {link['name']} is not an https link")
        if link["name"] in urls:
            raise UpdateError(f"release has two assets named {link['name']}")
        urls[link["name"]] = url
    if want not in urls or want + ".sig" not in urls:
        raise UpdateError(f"release {tag} has no {want} with signature")
    return Release(tag, version, urls[want], urls[want + ".sig"])


def latest_release(get: Callable[[str, int], bytes] = fetch) -> Release:
    raw = get(RELEASE_API, MAX_API)
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise UpdateError("release answer is not JSON") from e
    if not isinstance(data, list):
        raise UpdateError("release answer is not a list")
    if not data:
        raise UpdateError("no release published")
    return parse_release(data[0])


# --- the tarball ------------------------------------------------------------------------
def safe_extract(tar_path: str, dest: str, version: str) -> str:
    """Unpack a release tarball into `dest`; returns the tree. Everything must live below
    `tuxbutler-<version>/`: no absolute paths, no `..`, no hard links, no devices or fifos,
    symlinks only to a place inside the tree. Size and member count are capped."""
    top = f"tuxbutler-{version}"
    try:
        tf = tarfile.open(tar_path, "r:gz")
    except (tarfile.TarError, OSError) as e:
        raise UpdateError(f"tarball unreadable: {e}") from e
    with tf:
        members, total = [], 0
        try:
            for m in tf:
                members.append(m)
                if len(members) > MAX_MEMBERS:
                    raise UpdateError("tarball has too many entries")
                _check_member(m, top)
                total += max(m.size, 0)
                if total > MAX_UNPACKED:
                    raise UpdateError("tarball unpacks too large")
        except (tarfile.TarError, EOFError, OSError) as e:
            raise UpdateError(f"tarball unreadable: {e}") from e
        if not members:
            raise UpdateError("tarball is empty")
        try:
            tf.extractall(dest, members=members, filter="data")
        except (tarfile.TarError, OSError) as e:
            raise UpdateError(f"tarball not extracted: {e}") from e
    tree = os.path.join(dest, top)
    if not os.path.isdir(tree):
        raise UpdateError(f"tarball has no {top}/ directory")
    return tree


def _inside(path: str, top: str) -> bool:
    return path == top or path.startswith(top + "/")


def _check_member(m: tarfile.TarInfo, top: str) -> None:
    name = m.name
    if not name or name.startswith("/") or "\\" in name or "\0" in name:
        raise UpdateError(f"tarball entry with a bad path: {name[:100]!r}")
    if ".." in name.split("/"):
        raise UpdateError(f"tarball entry leaves the tree: {name[:100]!r}")
    if not _inside(posixpath.normpath(name), top):
        raise UpdateError(f"tarball entry outside {top}/: {name[:100]!r}")
    if m.issym():
        target = m.linkname
        if not target or target.startswith("/"):
            raise UpdateError(f"tarball link points outside the tree: {name[:100]!r}")
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
        if not _inside(resolved, top):
            raise UpdateError(f"tarball link points outside the tree: {name[:100]!r}")
    elif m.islnk():
        raise UpdateError(f"tarball has a hard link: {name[:100]!r}")
    elif not (m.isfile() or m.isdir()):
        raise UpdateError(f"tarball has a device, fifo or other special file: {name[:100]!r}")


_VERSION_LINE = re.compile(r'^__version__\s*=\s*["\']([^"\']+)["\']\s*$', re.MULTILINE)


def tree_version(tree: str) -> str:
    """__version__ of a source tree, read as text (never imported or run)."""
    try:
        with open(os.path.join(tree, "src/tuxbutler/__init__.py"), encoding="utf-8") as f:
            m = _VERSION_LINE.search(f.read(64 * 1024))
    except OSError as e:
        raise UpdateError("release has no src/tuxbutler/__init__.py") from e
    if not m:
        raise UpdateError("release has no __version__")
    return m.group(1)


# --- backup and restore -----------------------------------------------------------------
@dataclass
class Layout:
    """Where tuxbutler lives; `root` other than / only in tests."""
    root: str = "/"

    def path(self, rel: str) -> str:
        return os.path.join(self.root, rel)

    @property
    def lib(self) -> str:
        return self.path("usr/lib/tuxbutler")

    def managed_files(self) -> list[str]:
        """Existing managed files, relative to the root."""
        out = set()
        for pattern in MANAGED:
            for p in glob.glob(self.path(pattern)):
                if os.path.islink(p) or os.path.isfile(p):
                    out.add(os.path.relpath(p, self.root))
        return sorted(out)


def backup(layout: Layout, dest: str) -> dict:
    """Copy the installed code and the managed files to `dest` (replaced if present)."""
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, mode=0o700)
    if os.path.isdir(layout.lib):
        shutil.copytree(layout.lib, os.path.join(dest, "lib"), symlinks=True)
    files = layout.managed_files()
    for rel in files:
        target = os.path.join(dest, "files", rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy2(layout.path(rel), target, follow_symlinks=False)
    manifest = {"version": __version__, "files": files, "lib": os.path.isdir(layout.lib)}
    with open(os.path.join(dest, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f)
    return manifest


def restore(layout: Layout, src: str) -> None:
    """Put a backup back: code tree, managed files; managed files added since are removed."""
    with open(os.path.join(src, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    keep = set(manifest["files"])
    for rel in layout.managed_files():
        if rel not in keep:
            os.unlink(layout.path(rel))
    for rel in manifest["files"]:
        target = layout.path(rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(target)
        shutil.copy2(os.path.join(src, "files", rel), target, follow_symlinks=False)
    if manifest["lib"]:
        shutil.rmtree(layout.lib, ignore_errors=True)
        shutil.copytree(os.path.join(src, "lib"), layout.lib, symlinks=True)


# --- status, notice, opt-in -------------------------------------------------------------
def write_status(record: dict, path: str = STATUS_PATH) -> None:
    """Root-owned, world-readable (0644), replaced atomically. No secrets in it."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    os.chmod(d, 0o755)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=True)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_status(path: str = STATUS_PATH) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.loads(f.read(64 * 1024))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _short(value, n: int = 200) -> str:
    return str(value or "")[:n]


def notice_text(status: dict) -> str | None:
    """What the owner reads once in chat or app after an update ran; None if nothing to say."""
    result = status.get("result")
    old, new, reason = _short(status.get("from"), 40), _short(status.get("to"), 40), _short(status.get("reason"))
    when = _short(status.get("time"), 16).replace("T", " ")
    if result == "updated":
        return f"tuxbutler was updated from {old} to {new} ({when} UTC)."
    if result == "rolled_back":
        return f"The tuxbutler update to {new} failed and was undone ({when} UTC): {reason}. {old} is still installed."
    if result == "failed":
        return f"A tuxbutler update failed ({when} UTC): {reason}."
    return None


def autoupdate_enabled(path: str = AUTOUPDATE_FLAG) -> bool:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read(64).strip() == "on"
    except OSError:
        return False


def set_autoupdate(on: bool, path: str = AUTOUPDATE_FLAG) -> None:
    d = os.path.dirname(path)
    if not os.path.isdir(d):
        os.makedirs(d)
        os.chmod(d, 0o755)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("on\n" if on else "off\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# --- system commands --------------------------------------------------------------------
def run_command(argv: list, timeout: int) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=SAFE_ENV, cwd="/", timeout=timeout,
                           check=False)
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]}: timed out"
    except OSError as e:
        return 127, f"{argv[0]}: {e}"
    return r.returncode, r.stdout.decode("utf-8", "replace")


def owner_name() -> str | None:
    """The machine's owner, for the security tests (they write probes into that home)."""
    name = None
    with contextlib.suppress(OSError):
        with open(DEV_OWNER_FILE, encoding="utf-8") as f:
            name = f.read(64).strip()
    if not name:
        with contextlib.suppress(KeyError):
            members = grp.getgrnam(OWNER_GROUP).gr_mem
            name = members[0] if members else None
    return name if name and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name) else None


def check_argv(tree: str, owner: str, rid: str) -> list[str]:
    """Security tests of the new tree in their own transient unit: the update unit's
    sandbox (no homes, private /tmp) would hide exactly what they have to probe."""
    env = {"TUXBUTLER_SECURITY_TESTS": "1", "PYTHONDONTWRITEBYTECODE": "1", "SUDO_USER": owner,
           "PATH": SAFE_PATH, "LANG": "C.UTF-8"}
    argv = ["systemd-run", f"--unit=tuxbutler-update-check-{rid}", "--wait", "--pipe",
            "--collect", "--quiet", "--service-type=exec", "-p", f"WorkingDirectory={tree}"]
    for k, v in env.items():
        argv += ["-p", f"Environment={k}={v}"]
    return [*argv, "--", "/usr/bin/python3", "-m", "pytest", "tests/security", "-q",
            "-p", "no:cacheprovider"]


def pytest_available() -> bool:
    return importlib.util.find_spec("pytest") is not None


# --- the update -------------------------------------------------------------------------
@dataclass
class Outcome:
    result: str  # off | up_to_date | updated | rolled_back | failed | refused
    reason: str = ""
    old: str = __version__
    new: str | None = None
    warnings: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.result in ("off", "up_to_date", "updated")


class Updater:
    def __init__(self, layout: Layout | None = None, get: Callable[[str, int], bytes] = fetch,
                 command: Command = run_command, signers: str = SIGNERS,
                 flag: str = AUTOUPDATE_FLAG, cache: str = CACHE_DIR, lock: str = LOCK_PATH,
                 status: str = STATUS_PATH, audit: AuditLog | None = None,
                 installed: str = __version__, keygen: str | None = None,
                 has_pytest: Callable[[], bool] = pytest_available,
                 owner: Callable[[], str | None] = owner_name, out=None):
        self.layout = layout or Layout()
        self.get, self.command = get, command
        self.signers, self.flag, self.cache, self.lock = signers, flag, cache, lock
        self.status_path = status
        self.audit = audit if audit is not None else AuditLog(AUDIT_DIR)
        self.installed, self.keygen = installed, keygen
        self.has_pytest, self.owner = has_pytest, owner
        self.out = out or sys.stdout

    def say(self, text: str) -> None:
        print(text, file=self.out, flush=True)

    # --- read only ------------------------------------------------------------------
    def check(self) -> dict:
        """Installed vs latest, without downloading the release itself."""
        info = {"installed": self.installed, "autoupdate": autoupdate_enabled(self.flag)}
        try:
            check_signers(self.signers, self.keygen)
            info["release_key"] = True
        except (UpdateError, OSError) as e:
            info["release_key"], info["key_problem"] = False, str(e)
        rel = latest_release(self.get)
        info["latest"] = rel.version
        info["update_available"] = is_newer(rel.version, self.installed)
        return info

    # --- the whole run --------------------------------------------------------------
    def run(self, auto: bool, strict: bool) -> Outcome:
        """`auto`: only if the owner switched it on. `strict`: no post-check counts as
        failure (unattended runs)."""
        if auto and not autoupdate_enabled(self.flag):
            return Outcome("off", "automatic updates are off")
        old_umask = os.umask(0o022)  # installed code must stay readable for owner and agent
        try:
            os.makedirs(os.path.dirname(self.lock), exist_ok=True)
            with open(self.lock, "w") as lockf:
                try:
                    fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return Outcome("refused", "another update is running")
                outcome = self._run(strict)
        finally:
            os.umask(old_umask)
        mode = "auto" if auto else "manual"
        if outcome.result != "up_to_date" or not auto:
            self._record(outcome, mode)
        return outcome

    def _run(self, strict: bool) -> Outcome:
        try:
            keygen = check_signers(self.signers, self.keygen)
        except Refused as e:
            return Outcome("refused", str(e), self.installed)
        except OSError as e:
            return Outcome("refused", f"release key file unreadable: {e}", self.installed)
        try:
            rel = latest_release(self.get)
        except UpdateError as e:
            return Outcome("failed", str(e), self.installed)
        if not is_newer(rel.version, self.installed):
            return Outcome("up_to_date", f"latest release is {rel.version}", self.installed, rel.version)
        self.say(f"Update {self.installed} -> {rel.version}")
        work = os.path.join(self.cache, "download")
        try:
            tree = self._fetch_and_verify(rel, work, keygen)
        except (UpdateError, OSError) as e:
            shutil.rmtree(work, ignore_errors=True)
            return Outcome("failed", str(e), self.installed, rel.version)
        warnings, tests = [], self.has_pytest()
        if not tests:
            if strict:
                shutil.rmtree(work, ignore_errors=True)
                return Outcome("failed", "python3-pytest missing: the post-update security check "
                               "cannot run", self.installed, rel.version)
            warnings.append("python3-pytest missing: security tests after the update skipped")
            self.say("WARNING: " + warnings[-1])
        try:
            return self._install(rel, tree, tests, warnings)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _fetch_and_verify(self, rel: Release, work: str, keygen: str) -> str:
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work, mode=0o700)
        os.chmod(os.path.dirname(work), 0o700)
        tar_path = os.path.join(work, rel.tarball_name)
        sig_path = tar_path + ".sig"
        for url, path, cap in ((rel.tarball_url, tar_path, MAX_TARBALL), (rel.sig_url, sig_path, MAX_SIG)):
            data = self.get(url, cap)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        verify_signature(tar_path, sig_path, self.signers, keygen)
        self.say("Signature ok.")
        tree = safe_extract(tar_path, os.path.join(work, "tree"), rel.version)
        inside = tree_version(tree)
        if inside != rel.version:
            raise UpdateError(f"release {rel.tag} contains version {inside[:40]}")
        for need in ("dev/install-files.sh", "tests/security"):
            if not os.path.exists(os.path.join(tree, need)):
                raise UpdateError(f"release has no {need}")
        return tree

    def _install(self, rel: Release, tree: str, tests: bool, warnings: list) -> Outcome:
        bak = os.path.join(self.cache, "backup")
        try:
            backup(self.layout, bak)
        except OSError as e:
            return Outcome("failed", f"backup failed, nothing changed: {e}", self.installed, rel.version)
        rc, out = self.command(["sh", os.path.join(tree, "dev/install-files.sh"), tree], CMD_TIMEOUT)
        problem = f"install failed (exit {rc}): {_tail(out)}" if rc != 0 else self._restart()
        if not problem and tests:
            problem = self._post_check(tree)
        if not problem:
            self.say(f"Updated to {rel.version}.")
            return Outcome("updated", "; ".join(warnings), self.installed, rel.version, warnings)
        self.say(f"Update failed, rolling back: {problem}")
        try:
            restore(self.layout, bak)
        except (OSError, ValueError, KeyError) as e:
            return Outcome("failed", f"{problem}; ROLLBACK FAILED: {e}", self.installed, rel.version)
        after = self._reload_after_restore()
        reason = problem + (f"; after rollback: {after}" if after else "")
        return Outcome("rolled_back", reason, self.installed, rel.version)

    def _restart(self) -> str:
        rc, out = self.command(["systemctl", "restart", *SERVICES], RESTART_TIMEOUT)
        if rc != 0:
            return f"restart failed: {_tail(out)}"
        for unit in MUST_BE_ACTIVE:
            rc, _ = self.command(["systemctl", "is-active", "--quiet", unit], 60)
            if rc != 0:
                return f"{unit} not running after the update"
        return ""

    def _post_check(self, tree: str) -> str:
        owner = self.owner()
        if not owner:
            return f"security tests need the owner account (group {OWNER_GROUP} is empty)"
        self.say("Running the security tests of the new version ...")
        rc, out = self.command(check_argv(tree, owner, secrets.token_hex(4)), CHECK_TIMEOUT)
        return "" if rc == 0 else f"security tests failed (exit {rc}): {_tail(out)}"

    def _reload_after_restore(self) -> str:
        problems = []
        steps = [["systemctl", "daemon-reload"]]
        for p in sorted(glob.glob(self.layout.path("etc/apparmor.d/tuxbutler-*"))):
            steps.append(["apparmor_parser", "-r", p])
        if glob.glob(self.layout.path("etc/audit/rules.d/tuxbutler*.rules")):
            steps.append(["augenrules", "--load"])
        for argv in steps:
            rc, out = self.command(argv, CMD_TIMEOUT)
            if rc != 0:
                problems.append(f"{argv[0]} exit {rc}")
        problem = self._restart()
        if problem:
            problems.append(problem)
        return "; ".join(problems)

    def _record(self, o: Outcome, mode: str) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        status = {"from": o.old, "to": o.new, "result": o.result, "reason": o.reason[:500],
                  "mode": mode, "time": now}
        try:
            write_status(status, self.status_path)
        except OSError as e:
            self.say(f"WARNING: status file not written: {e}")
        if o.result == "up_to_date":
            return
        try:
            self.audit.write({"rid": secrets.token_hex(6), "peer_uid": os.getuid(),
                              "peer_pid": os.getpid(), "action": "tuxbutler.update",
                              "args": {"from": o.old, "to": o.new, "mode": mode}, "tier": None,
                              "status": o.result, "reason": o.reason[:500]})
        except OSError as e:
            self.say(f"WARNING: audit record not written: {e}")


def _tail(text: str, n: int = 300) -> str:
    text = " ".join((text or "").split())
    return text[-n:] if text else "no output"
