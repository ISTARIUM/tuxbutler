"""Broker actions as agent tools (spec §11.2): one tool per action, schema from the validators."""

from __future__ import annotations

from .actions import ACTIONS, Action, Param
from .settings import RETENTION_DAYS
from .validate import IntRange, OneOf, Pattern

# The broker's internal action, described here without a broker instance.
_INTERNAL = {"audit.retention": Action("audit.retention", "confirm", None, {"days": Param(RETENTION_DAYS)})}

DESCRIPTIONS = {
    "pkg.search": "Search apt, Flathub and the Snap Store for software.",
    "pkg.info": "Details about one package.",
    "pkg.list_installed": "List installed packages, optionally from one source.",
    "pkg.updates": "List available updates.",
    "pkg.install": "Install a package. Prefer Flathub (source=flatpak) for desktop apps.",
    "pkg.remove": "Remove a package. Needs the owner's approval if apt would remove more.",
    "pkg.upgrade_all": "Install all available updates (apt, Flatpak, snaps).",
    "pkg.purge": "Remove an apt package including its system configuration.",
    "pkg.autoremove": "Remove packages nothing needs any more.",
    "pkg.add_repo": "Add a PPA software source.",
    "svc.status": "State of a system service.",
    "svc.list_failed": "List failed system services.",
    "svc.start": "Start a system service (allowlisted services only).",
    "svc.stop": "Stop a system service (allowlisted services only).",
    "svc.restart": "Restart a system service (allowlisted services only).",
    "svc.enable": "Start a system service at boot (allowlisted services only).",
    "svc.disable": "Do not start a system service at boot (allowlisted services only).",
    "log.system": "Read the system journal (entries with user data are filtered out).",
    "hw.info": "PCI and USB devices, disks.",
    "hw.drivers_list": "Recommended proprietary drivers.",
    "hw.driver_install": "Install the recommended drivers.",
    "disk.usage": "Free space on the system drives.",
    "disk.clean_caches": "Delete the package download cache.",
    "net.status": "Network connectivity and devices.",
    "sys.timezone": "Set the time zone, e.g. Europe/Berlin.",
    "sys.hostname": "Set the computer name.",
    "power.reboot": "Restart the computer.",
    "audit.retention": "Change how many days the audit log is kept.",
}

TIER_NOTE = {
    "read": "",
    "change": " Runs right away and is logged.",
    "confirm": " Waits until the owner approves it on this computer (up to 15 minutes).",
}


def tool_name(action: str) -> str:
    """MCP tool names allow no dots."""
    return action.replace(".", "_")


def _schema(p: Param) -> dict:
    c = p.check
    if isinstance(c, IntRange):
        return {"type": "integer", "minimum": c.lo, "maximum": c.hi}
    if isinstance(c, OneOf):
        return {"type": "string", "enum": list(c.choices)}
    if isinstance(c, Pattern):
        return {"type": "string", "description": c.what, "maxLength": c.max_len}
    return {"type": "string"}


def _tier_word(a: Action) -> str:
    # Callable tiers (removals) depend on the arguments: describe the stricter case.
    return a.tier if isinstance(a.tier, str) else "confirm"


def all_actions() -> dict[str, Action]:
    return {**ACTIONS, **_INTERNAL}


def tool_list() -> list[dict]:
    tools = []
    for name, a in all_actions().items():
        props = {k: _schema(p) for k, p in a.params.items()}
        tools.append({
            "name": tool_name(name),
            "description": DESCRIPTIONS.get(name, name) + TIER_NOTE[_tier_word(a)],
            "inputSchema": {"type": "object", "properties": props,
                            "required": [k for k, p in a.params.items() if p.required],
                            "additionalProperties": False},
        })
    return tools


def action_for(tool: str) -> str | None:
    return next((n for n in all_actions() if tool_name(n) == tool), None)
