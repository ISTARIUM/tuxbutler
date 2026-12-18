# Recipes ("Rezepte")

A recipe is a ready-made setup for a whole task, for example "install OBS Studio with
its virtual camera". It is a structured file that ships with tuxbutler, not a text
for the agent. `tuxbutler rezept <name>` runs it deterministically: no AI model is involved,
and the owner, not tuxbutler, makes every choice.

```
tuxbutler rezept                                   # list the shipped recipes
tuxbutler rezept obs-studio --trockenlauf          # show plan and checks, change nothing
tuxbutler rezept obs-studio --option edge=flathub
```

## 1. Where recipes come from

1. Recipes are TOML files in the package directory `src/tuxbutler/rezepte/<name>.toml`. They
   are part of the source tree, so the signed release tarball and `dev/install-files.sh`
   ship them; installed they are root-owned, mode 0644, under `/usr/lib/tuxbutler/`.
2. Only that directory is ever read. The name must match `^[a-z0-9-]{1,40}$`, symlinks are
   not followed. A pasted text, a file of the owner or of the agent never becomes a recipe.
   Read as root (the broker), the directory and the file must belong to uid 0 and be
   writable by neither group nor others; otherwise the recipe is refused.
3. Recipes from third parties are not supported.

## 2. Format

```toml
titel = "Short title"
beschreibung = "What the recipe sets up, in plain words."

[optionen.edge]                       # owner's choices: a fixed list, one default
frage = "Install Microsoft Edge"
werte = ["apt-microsoft", "flathub", "nein"]
standard = "apt-microsoft"

[[schritt]]
id = "edge"                           # a-z, 0-9, -; unique
typ = "paket"                         # one of the step types below
titel = "Install Microsoft Edge"
wenn = { edge = "apt-microsoft" }     # optional: run only for these option values
quelle = "apt"
name = "microsoft-edge-stable"
```

Unknown keys, unknown step types and values outside the allowlists make the whole recipe
invalid. Options are only ever set by the owner (`--option name=value`), never guessed.

## 3. Step types

The set is closed. Every root-side type has a deterministic "already done?" check, so running
a recipe again resumes where it stopped.

| Type | Runs | What it does | Done when |
|---|---|---|---|
| `pruefen` | broker, read only | OS version, graphics (lspci), Secure Boot (EFI variable, never `mokutil`), named apt packages and flatpaks installed or not. Warnings are shown, never blocking. | always shown |
| `paket` | broker, root | apt or flatpak install through the agent's own `pkg.install` validation and executor (exact names). `bei_fehler = "weiter"` continues with the next step if the install fails. | installed |
| `apt_quelle` | broker, root | third-party apt source with a pinned key: download over https (size cap, timeout), read by tuxbutler's own key reader (see below), keyring written as exactly the checked binary packets, a deb822 `.sources` file with `Signed-By:`, an apt pin, then `apt-get update` (see "apt sources" below) | keyring holds that fingerprint, sources file has the same deb822 fields, pin file identical, no old `.list` form left |
| `flatpak_quelle` | broker, root | the system-wide Flatpak remote `flathub` with a pinned key: needs an earlier `paket` step installing the apt package `flatpak`; downloads the recipe's `.flatpakrepo` over https (size cap), checks its `Url=` against the recipe and reads `GPGKey=` with the same key reader, then `flatpak remote-add --system --if-not-exists flathub` with a file holding only that URL and key | `flatpak remotes --system` lists `flathub` with the recipe's URL and `/var/lib/flatpak/repo/config` does not set `gpg-verify=false` for it |
| `datei` | broker, root | writes a file verbatim from the recipe, atomically, owner root, mode 0644 or 0755 | same content and mode |
| `modul` | broker, root | `modprobe -- <name>` for a code allowlist (`v4l2loopback`), then checks `/sys/module/<name>` and an optional device path. If modprobe reports a signature error ("Key was rejected by service", "Required key not available"), the step's `mensch` text tells the owner what only they can do (enroll the MOK key, confirm it after a reboot). If the module was already loaded but the device path is missing, it runs with older settings: the hint says to reboot. `bei_fehler = "weiter"` continues with the next step. | module loaded, path present |
| `nutzer` | CLI, as the owner | `aktion = "autostart"`: autostart of an installed app (`user.autostart_add`). Through the butler, logged, undoable with `tuxbutler undo`; asked y/N | entry exists |
| `hinweis` | CLI | text shown at the end. With `nur_wenn_neu = ["<step id>", …]` (earlier `paket` steps only) it shows only if one of those steps installed its package in this run, not on a rerun where everything was there already | — |

Allowed targets:

1. `datei`: `/etc/modprobe.d/*.conf`, `/etc/modules-load.d/*.conf`, `/usr/local/bin/<name>`,
   `/usr/local/share/applications/*.desktop`. Plain file names, no `..`. Every directory on
   the way is opened without following symlinks and must belong to root and be writable by
   no one else; only `/usr/local/share/applications` may be created.
2. `apt_quelle`: keyrings in `/usr/share/keyrings` or `/etc/apt/keyrings` (`*.gpg`), sources in
   `/etc/apt/sources.list.d` (`*.sources`, deb822), pin in `/etc/apt/preferences.d`.
3. `flatpak_quelle`: only the remote `flathub`, https URLs only. A `flathub` remote that
   already exists with another URL, with `gpg-verify=false`, or whose settings cannot be
   read blocks the plan.
4. File contents pass the same text check as an elevated command (printable, no invisible
   format characters) and the elevated never-word list.

Content rules on top, checked when the recipe loads:

1. `/etc/modprobe.d`: only comments, blank lines and `options <module> …` for a module in the
   code allowlist. No `install`, `remove`, `softdep`, `blacklist` or `alias`: the first two
   run commands as root on every load, the others change other drivers.
2. `/etc/modules-load.d`: every line that is not a comment names an allowlisted module.
3. No backslash in either: both parsers join continued lines, which would hide a second
   directive behind a harmless one.
4. `/usr/local/bin/<name>` is refused if `<name>` exists in `/usr/bin`, `/usr/sbin`, `/bin` or
   `/sbin`; `/usr/local/share/applications/<id>.desktop` if `<id>.desktop` exists in
   `/usr/share/applications` or `/var/lib/flatpak/exports/share/applications`. `/usr/local`
   comes first in `PATH` and in the menu, so the recipe's file would shadow the system's.
   Checked when planning and again right before writing.

A file that already exists with different content is only replaced if an earlier run of the
same recipe wrote it (its SHA-256 is kept in the root-only
`/var/lib/tuxbutler-broker/rezepte/<name>.json`). Otherwise the plan shows the step as blocked
and nothing runs.

**Backups.** Before a run replaces or removes a file (`datei` target, keyring, sources file,
pin, old `.list`), it copies the previous content to
`/var/lib/tuxbutler-broker/rezepte/backup/<recipe>/<run id>/<original path>` (root-only,
0600). The run result and the audit record of the step list every backup path.

Keys are checked without gpg. tuxbutler decodes the armor itself (checksum included) and
reads the OpenPGP packets in plain Python (RFC 4880 v4 fingerprints). It refuses a key unless
the download holds exactly one primary key and that key has the recipe's fingerprint. It
also refuses secret key material, key versions other than 4, packet types a public keyring
does not contain, and cut-off data. The keyring apt gets is exactly the checked bytes.
The reader does not verify signatures, in particular not the binding signatures of subkeys:
a subkey in the download is passed on unchecked. That is covered elsewhere: the primary
fingerprint is pinned in the shipped recipe, the download is https only, and apt (gpgv) and
flatpak verify every binding signature themselves before they accept a repository signature
made with a subkey.

### apt sources

An `apt_quelle` step writes what current vendor packages write themselves:

```toml
quelldatei = "/etc/apt/sources.list.d/microsoft-edge.sources"
vorrang = "microsoft-edge-*"
inhalt = '''
Types: deb
URIs: https://packages.microsoft.com/repos/edge-stable
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/microsoft-edge.gpg
'''
```

1. `inhalt` holds exactly the fields `Types` (only `deb`), `URIs` (one https URI), `Suites`,
   `Components`, optional `Architectures` and `Signed-By` (the step's keyring), one line each.
   No `Trusted`, `Enabled` or other fields.
2. **Done-check by fields, not bytes.** An existing sources file counts as done if its
   parsed deb822 fields are the same (order, case of field names, a trailing `/` on the URI,
   comments, `X-Repolib-Name` and a repeated identical `Architectures` line do not matter).
   Any other field, value or a second stanza makes it a foreign file. The keyring counts as
   done if it holds the pinned fingerprint.
3. **Pin.** The step also writes `/etc/apt/preferences.d/tuxbutler-<name>.pref`: everything
   from the source's host at priority 1, only the `vorrang` packages at 500. A vendor
   repository can then never replace a system package, only install its own. The pin file
   is part of the done-check.
4. **Old `.list` form.** For a source in `LEGACY_LISTS` (code, not recipe), an old one-line
   `.list` file is the vendor's own if every non-comment line matches the vendor's pattern;
   the step removes it (backed up), as the vendor package does. Anything else in that file
   blocks the plan.
5. **Edge.** The `microsoft-edge-stable` package's postinst deletes a `microsoft-edge.list`
   matching `deb [arch=…amd64…] http(s)://packages.microsoft.com/repos/edge stable main`,
   writes `microsoft-edge.sources` with the fields above and rewrites
   `/usr/share/keyrings/microsoft-edge.gpg` from the key embedded in the package. Because the
   recipe writes the same fields and checks fields and fingerprint, a later Edge install or
   update leaves the step done. `tests/security` checks that no Microsoft key ends up in
   `/etc/apt/trusted.gpg.d` (trusted for every source).
6. **Rollback.** If `apt-get update` fails after the step wrote its files, every file it
   wrote is restored to its previous content (or deleted if it did not exist) before the
   error is reported, so the machine's package lists keep working.

### Package lists

A real run starts with one `apt-get update` if any apt package step is open. So the plan shows
an apt package that the current lists do not know as open, with the note "Paketlisten werden
beim Lauf aktualisiert"; if the package is still unknown after the update, the run stops
there. Steps that depend on a source the same recipe sets up (an apt package from an
`apt_quelle`, a flatpak after `flatpak_quelle`) show as open with the note "checked during
the run" in the same way.

## 4. Trust and approval

1. **Owner only.** Recipes exist only on `approve.sock`. The agent cannot reach that socket,
   so it can never plan or start a recipe.
2. **Plan.** The CLI sends `recipe_plan {name, options}`. The broker loads and validates the
   recipe and returns every step as done, open, skipped by option or blocked, with every
   root-side effect spelled out (packages and source, apt key URL and fingerprint, each file
   with full content and mode, modules) and a plan hash.
3. **One approval.** The owner reads the card and answers y/N. The CLI sends
   `recipe_run {name, options, plan_hash}`. The broker plans again and refuses if the hash
   differs ("system changed, look again"). If any root step is open it asks for the owner's
   password once (polkit `auth_admin`, pinned to the CLI process, as for an elevated
   approval), plans again under the change lock, takes the `/etc` + package snapshot and runs
   the open steps in order, streaming progress to the terminal.
4. **No improvising.** A step whose validation fails at run time stops the run; there is no
   fallback to free commands. Steps the owner's side does (autostart) run after the root part,
   in the owner's own account.
5. **Audit.** Every step goes to the audit log as `recipe.<type>` with recipe name, SHA-256 of
   the recipe file and the plan hash; file contents appear as their SHA-256, replaced files
   with their backup path. The initial package list update is `recipe.apt_update`.
6. **Blocked plan.** A plan with a blocked step never runs, and a dry run (`--trockenlauf`)
   of it exits with 1 as well.
7. **Ctrl-C.** `tuxbutler rezept` prints one line ("Abgebrochen. …") and exits with 130. If
   the run had started, the broker notices the closed connection: the step running at that
   moment finishes (apt or dpkg are never killed halfway), no further step starts, and
   `recipe.run` ends in the audit log with status `aborted`. Running the recipe again plans
   from the real system state and resumes at the first open step.
8. **End of a run.** After the owner steps come the hints, then once more everything only the
   owner can do (such as enrolling the MOK key, which a module step reports) so it does not
   scroll away, and on a clean run the line "Alles erledigt.".

## 5. Adding a recipe

1. Write `src/tuxbutler/rezepte/<name>.toml` with the types above. Recipes are German for now;
   their output on the terminal is German as well.
2. A new file target, module or step type is a code change in `src/tuxbutler/recipes.py`
   (allowlists, done-check, runner) with tests, never something a recipe can declare.
3. `python3 -m pytest` loads every shipped recipe and fails on unknown keys or types,
   disallowed paths or modules, protected words in file contents and step types without a
   done-check.
4. Check a third-party key against the vendor's published fingerprint and the live key, and
   write where it came from in a comment next to the step.

Not yet: undoing a recipe (`--undo`), recipes in the desktop app.
