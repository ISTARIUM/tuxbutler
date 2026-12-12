# tuxbutler

An AI agent that administers a Linux desktop for people without Linux knowledge
(installs, settings, maintenance) without access to their personal data.

> **Alpha (0.1.0a1).** Broker, isolation and terminal chat with the agent (needs a Claude
> subscription). Snapshots, installer and Matrix chat follow.
> Not ready for everyday use; only install it on a machine you can afford to reset.
> Specification: [`docs/spec.md`](docs/spec.md).

## How it works

1. The agent runs as its own unprivileged user, without root.
2. Every admin action goes through a small broker with a fixed whitelist.
3. Home directories stay locked for the agent (file permissions, systemd, AppArmor).
4. Risky actions need your local approval at the machine.
5. Snapshots before every change, plus a rescue mode that works without AI.

## Target system

Ubuntu 24.04 LTS (26.04 LTS planned). Sets up on an existing system, including dual boot
with Windows; partitions are never changed.

## Trying the alpha

Step by step, starting from an installed Ubuntu: [`docs/install.md`](docs/install.md).

Ubuntu 24.04 only, needs root. The script shows what it will change and asks before it starts;
`dev/uninstall.sh` undoes everything except the audit log (`--purge` deletes that too).

The broker keeps its audit log for 30 days. `tuxbutler retention` shows the period,
`tuxbutler retention 90` changes it; `tuxbutler log` shows the last entries.

```sh
rm -rf ~/tuxbutler && mkdir ~/tuxbutler \
  && wget -qO- https://gitlab.com/mymuc/tuxbutler/-/archive/main/tuxbutler-main.tar.gz \
   | tar xz -C ~/tuxbutler --strip-components=1 \
  && sudo bash ~/tuxbutler/dev/laptop-test.sh
```

Then log out and in again, sign the agent in once with `sudo tuxbutler-login` and chat with
`tuxbutler chat`.

Undo: `sudo sh ~/tuxbutler/dev/uninstall.sh` (add `--purge` to delete the audit log)

## Licence

tuxbutler is **source available**, not open source in the OSI sense. It is licensed under the
[PolyForm Noncommercial License 1.0.0](LICENSE).

1. Free for personal use, research, education, non-profit organisations and public institutions.
2. Commercial use of any kind, including commercial forks or embedding in a product or
   service, needs a separate licence from ISTARIUM.

## Contact

Commercial licences and all other enquiries: [istarium.eu](https://istarium.eu)

Copyright 2026 ISTARIUM
