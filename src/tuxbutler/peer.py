"""Who is on the other end of a socket, and what may they do (spec §4.3)."""

from __future__ import annotations

import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass

AGENT_USER = "tuxbutler"
APPROVER_GROUP = "tuxbutler-users"


@dataclass(frozen=True)
class Peer:
    pid: int
    uid: int
    gid: int


def peer_of(sock: socket.socket) -> Peer:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return Peer(*struct.unpack("3i", raw))


def user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


class Policy:
    """broker.sock: agent and root. approve.sock: root and approver group, never the agent."""

    def __init__(self, agent_uid: int, approver_gid: int):
        self.agent_uid = agent_uid
        self.approver_gid = approver_gid

    @classmethod
    def from_system(cls) -> "Policy":
        return cls(pwd.getpwnam(AGENT_USER).pw_uid, grp.getgrnam(APPROVER_GROUP).gr_gid)

    def may_call(self, peer: Peer) -> bool:
        return peer.uid in (0, self.agent_uid)

    def may_approve(self, peer: Peer) -> bool:
        if peer.uid == self.agent_uid:
            return False
        if peer.uid == 0:
            return True
        return self.approver_gid in self.groups_of(peer.uid)

    def groups_of(self, uid: int) -> list[int]:
        try:
            pw = pwd.getpwuid(uid)
        except KeyError:
            return []
        return os.getgrouplist(pw.pw_name, pw.pw_gid)

    def name_of(self, peer: Peer) -> str:
        return user_name(peer.uid)
