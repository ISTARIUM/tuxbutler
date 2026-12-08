# tuxbutler

An AI agent that administers a Linux desktop for people without Linux knowledge
(installs, settings, maintenance) without access to their personal data.

**Status:** early development. Broker and isolation (milestone 1) are in place, the AI agent
follows. Not ready for use. Specification: [`docs/spec.md`](docs/spec.md).

## How it works

1. The agent runs as its own unprivileged user, without root.
2. Every admin action goes through a small broker with a fixed whitelist.
3. Home directories stay locked for the agent (file permissions, systemd, AppArmor).
4. Risky actions need your local approval at the machine.
5. Snapshots before every change, plus a rescue mode that works without AI.

## Target system

Ubuntu 24.04 LTS (26.04 LTS planned). Sets up on an existing system, including dual boot
with Windows; partitions are never changed.

## Licence

tuxbutler is **source available**, not open source in the OSI sense. It is licensed under the
[PolyForm Noncommercial License 1.0.0](LICENSE).

1. Free for personal use, research, education, non-profit organisations and public institutions.
2. Commercial use of any kind, including commercial forks or embedding in a product or
   service, needs a separate licence from ISTARIUM.

## Contact

Commercial licences and all other enquiries: [istarium.eu](https://istarium.eu)

Copyright 2026 ISTARIUM
