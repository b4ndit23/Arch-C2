---
layout: default
title: Overview
---

<p class="eyebrow">Arch Linux · Hyprland · loopback only</p>

# ARCH·C2

A local dashboard and CLI for an Arch Linux workstation running Hyprland. It collects system health, disk usage, packages, network connections, security posture, routines and containers in one place, and exposes a small set of allowlisted actions.

The CLI (`bin/archctl`, Python standard library only) is the single source of truth. It returns a consistent JSON envelope. A Node 26 server exposes that data on loopback and serves a React dashboard with eight tabs. The server binds `127.0.0.1:8787`, checks the Host and Origin headers, and requires a per-process token for API calls.

[Install](install.md){: .btn} [Read the usage guide](usage.md){: .link} [Source on GitHub ↗](https://github.com/b4ndit23/Arch-C2){: .link}
{: .actions}

## Quick start

```sh
git clone https://github.com/b4ndit23/Arch-C2.git ~/arch-c2
cd ~/arch-c2
pnpm install
pnpm --dir web install
pnpm --dir web build
node server/index.ts
```

Open <http://127.0.0.1:8787>. Keys `1`–`8` switch tabs, `h`/`l` cycle tabs, `r` refreshes.

## Start here

| Page | What it covers |
| --- | --- |
| [Install](install.md) | Requirements, build, run, systemd unit, first checks, upgrade and uninstall |
| [Usage](usage.md) | Dashboard tabs, keyboard keys, common CLI workflows, routines and cleanup safety |
| [CLI reference](cli.md) | Commands, JSON envelope, data shapes and finding ids |
| [HTTP API](api.md) | Routes, SSE stream, action allowlist and host guard |
| [Architecture](architecture.md) | How the CLI, server and UI fit together |
| [Security](security.md) | Threat model, controls, action validation and what is never read |
| [Operations](operations.md) | Service management, logs, rebuilds, cleanup and recovery |

Source: <https://github.com/b4ndit23/Arch-C2>. License: GPL-3.0.
