import grp
import os
from types import SimpleNamespace

from tuxbutler import client


def _setup(monkeypatch, members, gid=4242, active=()):
    monkeypatch.setattr(client.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="mm"))
    monkeypatch.setattr(client.grp, "getgrnam",
                        lambda name: SimpleNamespace(gr_gid=gid, gr_mem=list(members)))
    monkeypatch.setattr(client.os, "getgroups", lambda: list(active))


def test_stale_session_suggests_reboot_and_sg(monkeypatch):
    _setup(monkeypatch, ["mm"])
    hint = client.access_hint()
    assert "Reboot" in hint and "sg tuxbutler-users" in hint


def test_not_member_suggests_usermod(monkeypatch):
    _setup(monkeypatch, [])
    assert "usermod -aG tuxbutler-users mm" in client.access_hint()


def test_active_member_points_at_install(monkeypatch):
    _setup(monkeypatch, ["mm"], active=[4242])
    assert "check the install" in client.access_hint()


def test_missing_group(monkeypatch):
    monkeypatch.setattr(client.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="mm"))
    def boom(name): raise KeyError(name)
    monkeypatch.setattr(client.grp, "getgrnam", boom)
    assert "not installed" in client.access_hint()
