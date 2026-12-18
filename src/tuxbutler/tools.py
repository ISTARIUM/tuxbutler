"""Broker actions as agent tools (spec §11.2): one tool per action, schema from the validators."""

from __future__ import annotations

from .actions import ACTIONS, Action, Param
from .butler import ACTIONS as USER_ACTIONS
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
    "sys.update_check": "Installed tuxbutler version and the latest signed release. Use it to tell "
                        "the owner about a new version.",
    "sys.update": "Install the latest signed tuxbutler release (fixed source, signature checked, "
                  "rolled back if the security tests fail). Ends this chat when the services restart.",
    "sys.elevated": "Run one shell command as administrator (root, bash) for a task no other tool "
                    "covers. The owner sees the command verbatim together with your reason.",
    "audit.retention": "Change how many days the audit log is kept.",
}

# Owner-account actions (butler, concept-butler §3). They run in the owner's chat program.
USER_DESCRIPTIONS = {
    "user.session_info": "Session type of the owner's desktop (x11 or wayland) and the desktop name. "
                         "Read it before proposing display settings.",
    "user.setting_list": "List the owner's desktop settings in one allowlisted gsettings schema.",
    "user.setting_get": "Read one of the owner's desktop settings (gsettings).",
    "user.setting_set": "Change one of the owner's desktop settings (gsettings, allowlisted schemas only; "
                        "wallpapers only from /usr/share/backgrounds).",
    "user.setting_reset": "Reset one of the owner's desktop settings to its default.",
    "user.shortcut_list": "List the owner's custom keyboard shortcuts.",
    "user.shortcut_add": "Add a keyboard shortcut that opens an installed app (never a command).",
    "user.shortcut_remove": "Remove a keyboard shortcut that tuxbutler added.",
    "user.apps_list": "List the apps installed for the owner (desktop id and name).",
    "user.default_app_get": "Which app opens a file type or link type for the owner.",
    "user.default_app_set": "Set the app that opens a file type, or http/https/mailto links.",
    "user.default_browser_set": "Make an installed browser the owner's default web browser (http and "
                                "https links and HTML files at once; one approval, one undo). Prefer "
                                "this over three user_default_app_set calls.",
    "user.autostart_list": "List what starts when the owner logs in.",
    "user.autostart_add": "Start an installed app when the owner logs in.",
    "user.autostart_remove": "Stop an app from starting at login (entries tuxbutler added, or system entries).",
    "user.extension_list": "List the owner's GNOME Shell extensions and whether they are on.",
    "user.extension_enable": "Turn on an installed GNOME Shell extension.",
    "user.extension_disable": "Turn off a GNOME Shell extension.",
    "user.config_read": "Read one allowlisted app config file below ~/.config (e.g. gtk-3.0/settings.ini).",
    "user.config_write": "Replace one allowlisted app config file below ~/.config with new content "
                         "(send the complete file).",
    "user.undo": "Undo the last change tuxbutler made in the owner's account.",
}

USER_TIER_NOTE = {
    "read": "",
    "approve": " Asks the owner first, in their chat program.",
    "approve_diff": " Asks the owner first and shows them the change as a diff.",
}

TIER_NOTE = {
    "read": "",
    "change": " Runs right away and is logged.",
    "confirm": " Waits until the owner approves it on this computer (up to 15 minutes).",
    "elevated": " Needs two approvals from the owner: a click and their password. Runs in a cage "
                "without access to homes, disks, firmware. Use only when no other tool fits; say why.",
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
    for name, (tier, params) in USER_ACTIONS.items():
        tools.append({
            "name": tool_name(name),
            "description": USER_DESCRIPTIONS.get(name, name) + USER_TIER_NOTE[tier],
            "inputSchema": {"type": "object", "properties": dict(params), "required": list(params),
                            "additionalProperties": False},
        })
    return tools


def action_for(tool: str) -> str | None:
    return next((n for n in [*all_actions(), *USER_ACTIONS] if tool_name(n) == tool), None)
