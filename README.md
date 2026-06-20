# Safe-SSH-Hardening

> Turns a stock Debian/Ubuntu (or RHEL/Arch/openSUSE) server into a key-only SSH host on a custom port with fail2ban — and does it with a **lock-out-proof rollback** that keeps the old port open until you prove a new session works.

![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu-blue)
![Shell](https://img.shields.io/badge/shell-bash-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

The daemon is **reloaded, never restarted**, so your current session survives. Everything is backed up first, and an auto-rollback timer is armed — a mistake can't strand you on a dead port.

---

## Contents

- [How it works](#how-it-works)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Options](#options)
- [The rollback safety net](#the-rollback-safety-net)
- [Management and diagnostics](#management-and-diagnostics)
- [File layout](#file-layout)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## How it works

```
        ┌─────────────┐
        │    apply    │  back up · install key · write hardening drop-in
        └──────┬──────┘  open NEW port · reload sshd (session kept alive)
               │         OLD port still open · auto-rollback timer armed
               ▼
     ┌────────────────────┐
     │  verify NEW port    │   ssh -p <new> user@host   (from a 2nd terminal)
     └─────┬─────────┬─────┘
      works│         │broken / no action
           ▼         ▼
     ┌──────────┐  ┌────────────────────────┐
     │ finalize │  │ rollback (auto/manual) │
     └────┬─────┘  └───────────┬────────────┘
      OLD port              original
      closed ✓            state restored
```

The script applies a hardening drop-in, opens the **new** port while leaving the **old** one open, and reloads `sshd`. The old port (and your password fallback) stays in place until you explicitly `--finalize`. If you don't — or the new port is unreachable — an armed timer auto-reverts everything.

---

## Features

- **WireGuard-grade caution** — `sshd` is validated with `sshd -t` and **reloaded, not restarted**, so the live session is never dropped.
- **Lock-out-proof rollback** — auto-revert via `systemd-run` (or `at` fallback) after a configurable timeout; manual `--rollback-now` any time.
- **Key access guard** — detects existing `authorized_keys`, lets you paste a public key, or generates an `ed25519` keypair as a last resort.
- **Hardening drop-in** — password & keyboard-interactive auth off, `publickey` enforced, `PermitRootLogin` set, `MaxAuthTries`/`LoginGraceTime` lowered, X11 forwarding off.
- **Custom port** — opened in the active firewall (`ufw` / `firewalld` / `nftables` / `iptables`) and labelled for **SELinux** where present.
- **fail2ban** — installed and configured for the new port automatically.
- **Socket-activation aware** — handles `ssh.socket` setups via a systemd override.
- **OpenSSH-version aware** — `KbdInteractiveAuthentication` vs. the legacy `ChallengeResponseAuthentication`.
- **Backups first** — timestamped `sshd_config` copy plus a full `tar.gz` snapshot of `sshd_config.d/`.
- **Re-run guard** — refuses to capture the *new* port as the "old" one and destroy your fallback (override with `--force`).

---

## Requirements

| Component | Minimum |
|-----------|---------|
| OS | Debian / Ubuntu (graceful fallback for RHEL / Arch / openSUSE) |
| Privileges | root (`sudo`) |
| SSH server | OpenSSH `sshd` installed |
| Core tools | `awk`, `grep`, `sed` |
| For auto-rollback | `systemd` (or `at` as a fallback) |

> ⚠️ **Don't run via `curl … | bash`.** The rollback safety net needs a persistent copy of the script on disk; a piped invocation is refused unless you pass `--no-rollback`.

Optional tooling is detected at runtime: `ufw` / `firewalld` / `nftables` / `iptables`, `fail2ban`, `semanage` (SELinux), `ssh-keygen`.

---

## Installation

```bash
git clone https://github.com/Drejelt/Safe-SSH-Hardening.git
cd ssh-setup
chmod +x ssh-setup.sh
sudo ./ssh-setup.sh --port 2222 --user alice
```

The script is interactive — anything not passed as a flag is prompted for, with sensible defaults.

---

## Usage

```bash
# 1) Apply hardening (keep THIS session open)
sudo ./ssh-setup.sh --port 2222 --user alice

# 2) From a NEW terminal, verify the new port works:
ssh -p 2222 alice@<host>

# 3a) Works? Lock it in (cancels rollback, closes the old port):
sudo ./ssh-setup.sh --finalize

# 3b) Broken? Revert now (or just wait for the timer):
sudo ./ssh-setup.sh --rollback-now
```

---

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `--port N` | New SSH port | prompted (suggests `2222`) |
| `--user NAME` | User that will log in with a key | `$SUDO_USER`, else prompted |
| `--root-login prohibit-password\|no` | `PermitRootLogin` value | `prohibit-password` |
| `--timeout MIN` | Minutes before auto-rollback | `15` |
| `--no-rollback` | Disable the auto-rollback timer | off (rollback armed) |
| `--force` | Re-apply over an unfinalized run | off |
| `--yes`, `-y` | Assume "yes" / non-interactive | off |
| `--finalize` | Confirm and lock down (close old port) | — |
| `--rollback-now` | Revert immediately | — |
| `-h`, `--help` | Show built-in help | — |

---

## The rollback safety net

The core safety property: **the old port and password reachability stay live until you explicitly finalize.**

- After `apply`, a timer (via `systemd-run`, or `at`) **auto-reverts** all changes after `--timeout` minutes (default **15**).
- Because the daemon is *reloaded*, the existing session is never dropped — a silent auto-revert can rescue you even when the new port is unreachable.
- `--finalize` cancels the timer, closes the old port at both the daemon and firewall level, and offers to **shred** any server-side private key that was generated.
- `--rollback-now` restores `sshd_config` from backup, removes the drop-ins, reopens the old port, and reloads.

---

## Management and diagnostics

```bash
# Effective SSH config as the daemon sees it
sudo sshd -T | grep -Ei 'port|passwordauth|permitrootlogin|pubkey'

# Service state
systemctl status ssh           # or sshd
sudo systemctl status ssh-setup-rollback.timer   # is a revert armed?

# fail2ban jail
sudo fail2ban-client status sshd

# Saved state and backups
cat  /var/lib/ssh-setup/state.env
ls -l /var/lib/ssh-setup/backups/
```

---

## File layout

| Path | Purpose |
|------|---------|
| `/var/lib/ssh-setup/` | State directory (run state + a private copy of the script) |
| `/var/lib/ssh-setup/backups/` | Timestamped `sshd_config` backups and snapshots |
| `/etc/ssh/sshd_config.d/99-hardening.conf` | The hardening drop-in |
| `/etc/fail2ban/jail.d/ssh-setup.conf` | fail2ban config for the new port |
| `/etc/systemd/system/ssh.socket.d/override.conf` | Port override (socket-activated setups only) |

---

## Troubleshooting

**The script refuses to run from a pipe.**
The rollback safety net needs a saved file. Download the script and run it directly, or pass `--no-rollback` to skip the timer.

**"A previous run is pending."**
An earlier `apply` was never finalized. Run `--finalize` or `--rollback-now` first — or `--force` to re-apply while preserving the original `OLD_PORT`.

**I can't reach the new port.**
Don't panic and don't close your current session. Reconnect on the **old** port (still open until `--finalize`), or wait for the auto-rollback timer (default 15 min) to restore everything.

**`sshd -t` failed.**
The config was *not* reloaded. Restore the last good config: `sudo cp /var/lib/ssh-setup/backups/sshd_config.<timestamp>.bak /etc/ssh/sshd_config` and reload.

**Port didn't change on a socket-activated host.**
The port is controlled by `ssh.socket`. Check `systemctl status ssh.socket` and the override at `/etc/systemd/system/ssh.socket.d/override.conf`.

**iptables rule disappeared after reboot.**
iptables rules aren't persistent — save them with `netfilter-persistent save` or `iptables-save`.

---

## License

MIT — see the [LICENSE](LICENSE) file.

> ⚠️ This script changes how you log in over SSH. Always keep your current session open and verify a new connection before `--finalize`. Provided "as is", without warranty.
