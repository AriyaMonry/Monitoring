# 🛡️ Auto-Monitoring System

### Your server needs attention. Your inbox doesn't need the noise.

Catch sustained resource pressure, failed services, and critical host events with a lightweight Linux agent that sends alerts to **Telegram or your Webhook**. Built-in persistence, duplicate suppression, and recovery checks help turn server noise into useful notifications.

![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)
![Systemd](https://img.shields.io/badge/systemd-integrated-brightgreen.svg)
![No pip packages](https://img.shields.io/badge/pip_packages-0-success.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

**Current release: `2.0.0`** · Python standard library only · MIT licensed

**One agent across your Linux fleet:** Debian, Ubuntu, Fedora, Rocky Linux, AlmaLinux, RHEL, CentOS Stream, openSUSE Leap/Tumbleweed, and Arch Linux. The installer detects the distribution and its package manager; Arch dependencies are installed manually.

| What makes it useful | What you get |
| :--- | :--- |
| 🔕 **Alerts with noise control** | Consecutive bad samples before resource alerts, duplicate suppression, sustained recovery checks, and an NTP boot grace period. |
| 🧠 **Host health in one place** | CPU, optional load average, RAM, swap usage **and active swap thrashing**, disk space, and inode usage. |
| 🔐 **Critical events covered** | SSH failure summaries and source IPs, kernel OOM events, failed systemd services, reboots, NTP synchronization loss, and TCP/UDP listener changes with a `/proc` fallback. |
| 📊 **Useful network accounting** | Daily RX/TX quotas, physical-interface filtering to reduce double counting, and aggregated error/drop reports with a minimum event threshold. |
| 📱 **Delivery that can retry** | Telegram, JSON Webhooks, or local stdout; a persistent queue that preserves alert/recovery order, retries with backoff, and reports losses from queue limits. |
| 👁️ **A monitor that watches itself** | Probe failure/recovery alerts, systemd health status and watchdog restarts, crash tracebacks, and timeouts for hung filesystem probes. |
| 🛡️ **Security built into deployment** | A dedicated service user, root-owned configuration, a hardened systemd sandbox, hidden token prompts, HTTPS for bearer tokens, and redirect refusal. |
| ⚙️ **Your thresholds, your workflow** | Interactive setup, reusable saved settings, unattended installation, per-feature switches, interface/port filters, and configuration reloads every cycle. |
| 🪶 **Small operational footprint** | No third-party Python packages; atomic state saves, container-awareness warnings, quota-aware load scaling, and staged upgrades with rollback of managed files and service state. |

[Quick Start](#quick-start) · [Supported Linux distributions](#supported-linux-distributions) · [Installation options](#installation-options)

---

## Quick Start

**Start monitoring with one command.** Use a Linux host with systemd running as PID 1, Python 3.8+, `curl`, `tar`, and sudo/root access:

```bash
curl -fsSL https://raw.githubusercontent.com/AriyaMonry/Monitoring/main/install.sh | sudo bash
```

Keep the terminal open: choose your checks, thresholds, and Telegram or Webhook credentials. The bootstrap downloads the current `main` source and asks whether missing system packages may be installed. The Python installer validates your settings, checks the selected prerequisites, tests the configured remote alert backend, and starts the hardened service.

**Already cloned the repository?** Run the same setup locally:

```bash
sudo python3 install.py install
```

The terminal installer uses English throughout, with numbered progress stages,
grouped configuration prompts, and a final service summary with useful commands.
Fixed choices (yes/no, log level, alert backend, and Telegram destination) use
radio menus: move with Up/Down and press Enter to accept. Log review supports
checkboxes: Space toggles an item and Enter accepts the selection. Plain or
redirected terminals offer numbered choices instead; names also work, and
multiple log levels can be entered as comma-separated numbers or names.
Color is enabled on supported interactive terminals; set `NO_COLOR=1` or
`TERM=dumb` for plain text. Redirected output is also plain text. The interface
uses only Bash and the Python standard library, with no terminal UI packages.

**See it running:**

```bash
systemctl status auto-monitoring
journalctl -u auto-monitoring -f
```

The agent uses no third-party Python packages. Linux tools and CA certificates may still be required for the checks and alert backend you enable; see the installation options below.

---

## Supported Linux distributions

**Keep one monitoring configuration across different Linux distributions.** The installer reads the host's distribution metadata and selects the matching package manager.

| Distribution family | Package manager | Automatic dependency installation |
| :--- | :--- | :--- |
| Debian, Ubuntu | `apt-get` | Yes, with `--auto-install-deps` |
| Fedora | `dnf` | Yes, with `--auto-install-deps` |
| Rocky Linux, AlmaLinux | `dnf`, falling back to `yum` | Yes, with `--auto-install-deps` |
| RHEL, CentOS Stream | `dnf`, falling back to `yum` | Yes, with `--auto-install-deps` |
| openSUSE Leap, Tumbleweed | `zypper` | Yes, with `--auto-install-deps` |
| Arch Linux | `pacman` | Manual dependencies; the agent can then be installed normally |

All targets require Python 3.8+ and systemd as PID 1. Arch preparation is shown below. Alpine Linux is outside the supported matrix because the installer requires systemd; legacy CentOS Linux is also outside the target matrix.

The installer reads `/etc/os-release`, falling back to `/usr/lib/os-release`. A recognized `ID` takes precedence over `ID_LIKE`; derivatives can inherit a known family through `ID_LIKE`. Unknown distributions can satisfy prerequisites manually, but are not assigned a package manager automatically.

This matrix describes installer support, not certification of every distribution release. Automated tests simulate distribution metadata and package commands. Older systemd versions may ignore newer sandbox directives; openSUSE releases and RPM systems with SELinux enabled should also be validated on a real host.

---

## Installation options

### Allow missing system packages

For local installation on Debian/Ubuntu, Fedora, Rocky/AlmaLinux, RHEL/CentOS Stream, or openSUSE, explicitly allow the installer to install missing prerequisites:

```bash
sudo python3 install.py install --auto-install-deps
```

Without this flag, missing tools and the package names for your distribution are reported before installation proceeds. The interactive bootstrap offers the same choice. Python must already be available before either installer starts.

### Prepare Arch Linux

Install dependencies manually, then use the bootstrap command above or the local installer below. This package command covers the default checks and HTTPS alert backends and includes a full system upgrade to avoid partial upgrades; the installer never runs it for you.

```bash
sudo pacman -Syu --needed python systemd iproute2 shadow coreutils ca-certificates
sudo python3 install.py install
```

### Install without prompts

Prepare `/etc/auto-monitoring/config.ini` with a working Telegram or Webhook backend first, then pass the supported flags through the bootstrap:

```bash
curl -fsSL https://raw.githubusercontent.com/AriyaMonry/Monitoring/main/install.sh | sudo bash -s -- --non-interactive --auto-install-deps
```

For a local checkout, use `sudo python3 install.py install -y --auto-install-deps`. Non-interactive mode reuses saved configuration and never prompts; it does not itself grant permission to install packages. The `stdout` backend sends no remote notifications and requires explicit interactive confirmation or `--force`. Closed standard input cannot approve it.

### Commands and flags

| Command | Purpose |
| :--- | :--- |
| `install.py install` | Interactive installation: user, config, and systemd service |
| `install.py uninstall` | Remove the service and `/opt` copy; keep config and state for review |
| `monitor.py run` | Start the monitoring daemon; used by the systemd unit |
| `monitor.py check` | Run one cycle and exit; root runs drop to the service user |
| `monitor.py test-alert` | Send one test alert through the configured backend |
| `monitor.py logs` | Select multiple application log levels to review from the service journal |
| `python3 -m unittest discover -v` | Run the isolated test files under `tests/` |

The old `Auto-Monitoring.py` path remains as a compatibility launcher. Use `monitor.py` for monitoring and `install.py` for installation.

| Installer flag | Purpose |
| :--- | :--- |
| `-y`, `--non-interactive` | Reuse existing or default settings without prompts |
| `--auto-install-deps` | Allow missing packages via `apt-get`, `dnf`, `yum`, or `zypper`; Arch remains manual |
| `--force` | Proceed with the `stdout` backend or a failing test alert |
| `--version` | Show the agent version and state schema version |

### Upgrade with recovery

Installation stages new code before stopping an existing service. Installed code is root-owned, with traversable directories and readable Python files even when the bootstrap uses a private `umask`. A failed file replacement, service operation, or unforced test alert restores the previous managed files and service state. Packages and account/group changes are not rolled back. If recovery itself fails, the installer reports the retained backup location for manual recovery.

---

## 📱 Visual Proof: What You See

*Clean, actionable, and visually clear alerts delivered directly to your Telegram or Webhook.*

**🔥 Resource Alert (Threshold Breached)**
> [WARNING] CPU ALERT
> Host: production-web-01
> Time: 2026-10-12T15:30:00Z
>
> cpu reached 92.5% above threshold 80%

**✅ Service Recovery**
> [INFO] CPU RESOLVED
> Host: production-web-01
> Time: 2026-10-12T15:45:00Z
>
> cpu recovered below 80%

**💀 Event Detection**
> [CRITICAL] 💀 OOM Detected
> Host: database-primary
> Time: 2026-10-12T02:14:12Z
>
> kernel: Out of memory: Killed process 1234 (python3) total-vm...

---

## 🧠 The Mental Model: Anti-Spam Logic

We built this agent to respect your sleep. It uses stateful tracking to filter out temporary spikes.

*   **Persistence (The Delay):** A CPU spike to 100% for 5 seconds isn't an emergency. The system requires multiple consecutive bad samples (e.g., 3 cycles = 6 minutes) before elevating an incident to `Active`. This debounce also applies to systemd failed units and NTP desynchronization.
*   **Suppression (The Silence):** Once an incident is `Active`, duplicate alerts are suppressed. You get one notification, not a flood.
*   **Recovery (The All-Clear):** An issue is only marked `Resolved` when the resource stays continuously healthy for a full Recovery Window (e.g., 10 continuous minutes).
*   **Missing samples:** a failed or disabled resource check breaks the observed persistence/recovery sequence. Disabling a failed probe does not announce recovery; that requires a successful observation after it is enabled again.
*   **Boot Grace:** After a reboot, NTP checks wait 5 minutes before judging time synchronization — a normal boot never emits a "Problem + Restored" pair.
*   **Delivery limits:** the persistent retry queue holds up to 100 ordinary alerts for up to 24 hours. Overflow and expiry are counted, and one separate, coalesced loss-summary notice is retained until the backend accepts it. This makes dropped alerts visible; it does not recover their original contents or guarantee exactly-once delivery.
*   **Ordered, bounded retries:** ordinary alerts stay in FIFO order, so a recovery cannot overtake its queued incident alert. Each cycle sends at most 20 messages and starts no further sends after a 30-second delivery budget; a send or state checkpoint already in progress finishes under its own timeout or I/O behavior. Remaining messages stay queued.

---

## ⚙️ Capabilities & Default Configurations

All configuration options are available in the interactive installer and saved to `/etc/auto-monitoring/config.ini`. This includes feature switches, thresholds, monitoring intervals and filters, the log level, and credentials for the selected Telegram or Webhook backend. Host information is detected automatically. Invalid answers are re-prompted, and required credentials must be supplied before setup continues.

Run `sudo python3 install.py install` again to reuse or change saved settings. When asked `Change saved configuration?`, press Enter to keep the default No, or select Yes to edit them. During editing, Enter preserves each saved value, including hidden tokens. For optional interface/port ignore lists and the Webhook bearer token, enter `-` to clear the saved value. Configuration is saved when installation applies the settings; cancelling the prompts leaves the existing file unchanged. Service starts and unattended installation with `-y` reuse saved configuration without prompting.

A safe, secret-free template is available at `config.example.ini`. You can also edit the configuration file directly. The file is re-read **every monitoring cycle** — edits apply without restarting the service.

### Telegram destination

Select **Private chat** or **Group** before entering the chat ID:

* **Private chat:** open your bot in Telegram and send `/start` or a message
  before testing delivery. Enter your positive numeric private chat ID.
* **Group:** add the bot to the target group and allow it to send messages.
  Entering a bare supergroup ID such as `4465655899` automatically saves
  `-1004465655899`. An already complete negative ID is preserved, so `-100`
  is never added twice. Legacy basic-group IDs such as `-123456` are also
  preserved when entered in full.

The installer displays the resulting destination before the delivery test.
Changing between Private chat and Group requires entering the new destination
ID; the previous destination's ID is not reused. Saved configurations already
contain the complete `telegram_chat_id`; unattended installations reuse it.

### Resource Thresholds

| Feature | Default | Description |
| :--- | :--- | :--- |
| 🧠 **CPU** | `80%` | Monitors sustained CPU utilization using tick deltas. |
| 📈 **Load Average** | `150%`, disabled by default | Optional 1-minute load average as a percentage of usable CPU cores. |
| 💾 **RAM** | `80%` | Detects memory starvation. |
| 🔄 **Swap** | `80%` | Alerts on high swap space usage. |
| 🔁 **Swap Activity** | `500 pages/s` | Alerts on real swap thrashing (pswpin/pswpout rate), separate from sticky swap usage. |
| 💽 **Disk Space** | `80%` | Tracks filesystem capacity across standard mounts. |
| 📁 **Inodes** | `80%` | Warns about inode exhaustion before new files can no longer be created. |

*   *Polling Interval:* `120s` | *Persistence:* `3 samples` | *Recovery:* `10 mins`

### Aggregation & Events

| Feature | Default Logic | Description |
| :--- | :--- | :--- |
| 📊 **Network Traffic** | `300 GB / day` | Daily RX/TX quotas — **physical interfaces only by default** (see migration note below). |
| 🌐 **Net Errors** | `12h window`, min 10 events | Aggregates packet errors and drops; single-packet noise is suppressed (`network_error_min`). |
| 🔐 **SSH Failures** | `12h window` | Failed logins and top tracked source IPs; handles whitespace in usernames and uses the final source address. Tracks at most 2,000 IPs per window; reports omitted-attempt counts and marks rankings partial when that limit is reached. |
| 💀 **OOM Killer** | `Next monitoring cycle` | Detects kernel Out-Of-Memory events via journald without resource-alert persistence delays. |
| ⚙️ **Systemd** | `Debounced` | Flags services that remain in a `failed` state (3 samples). |
| 🔄 **Reboots** | `Next monitoring cycle` | Detects a changed boot ID between saved monitoring cycles. |
| 🕐 **Time Sync** | `Debounced` | Alerts if NTP synchronization drops (3 samples + boot grace). |
| 🔌 **Ports** | `Next monitoring cycle` | Identifies newly opened/closed TCP/UDP listening ports; ignore list configurable (`port_ignore_patterns`). |

### Monitoring Options (new in 1.1.x)

| Key | Default | Description |
| :--- | :--- | :--- |
| `traffic_physical_only` | `true` | Count traffic only on interfaces with a physical device (bonds, VLANs, WireGuard, tailscale, libvirt bridges are virtual layers over a parent NIC — summing both double-counts). |
| `port_ignore_patterns` | *(empty)* | Comma-separated fnmatch patterns for port keys, e.g. `tcp *:5432,udp *:5353`. |
| `network_error_min` | `10` | Minimum total errors/drops per window before a report is sent. |
| `ignore_interfaces` | `lo,docker*,veth*,br-*` | Interfaces excluded from all network accounting. |
| `udp_ephemeral_port_min` | `0` (auto) | UDP ports above this are treated as ephemeral; `65536` tracks all UDP (e.g. WireGuard). |

Listening-port comparisons retain the address family: IPv4 uses `tcp`/`udp`,
and IPv6 uses `tcp6`/`udp6`. Existing ignore patterns such as `tcp *:443`
continue to match both families; use `tcp6 *:443` to ignore only IPv6.
The first successful check migrates older family-collapsed state without
reporting the format change itself as a port event. Subsequent IPv4/IPv6
listener changes are reported independently.

Filesystem checks share a 30-second waiting budget per cycle, with a maximum
10-second wait per mount. Deferred mounts get priority on following cycles;
failed or deferred mounts remain visible as failed probes. Swap activity keeps
its last valid counter sample and timestamp across a read failure, so missing
data cannot become a zero baseline or a false activity spike.

---

## 🧾 Logging, Diagnostics & Crash Visibility

Version `2.0.0` adds a consistent application logger designed for both local
execution and `systemd`:

* Logs are written to stderr with an ISO-8601 timestamp, severity, logger name,
  process ID, and message. Under `systemd`, they are collected by the journal
  with the identifier `auto-monitoring`.
* The logging level is configurable in `/etc/auto-monitoring/config.ini`:

  ```ini
  [logging]
  ; DEBUG, INFO, WARNING, ERROR, or CRITICAL
  level = INFO
  ```

* A normal cycle writes an `INFO` completion record. A degraded cycle (one or
  more probes failed, or state persistence failed) writes a `WARNING` record.
  A crashed cycle writes the full traceback at `ERROR` level. Systemd `STATUS`
  distinguishes healthy and degraded monitoring; watchdog pings indicate
  liveness only. Three consecutive failed cycles exit nonzero so
  `Restart=on-failure` can restart the agent. A successful cycle resets the
  failure counter.
* Uncaught process and worker-thread exceptions are captured by a crash hook at
  `CRITICAL` level before the process exits. The systemd unit uses
  `Restart=on-failure`, so an unexpected process crash is both visible in logs
  and automatically restarted.

Useful diagnostic commands:

```bash
# Select multiple levels interactively (WARNING and ERROR selected initially)
sudo python3 /opt/auto-monitoring/monitor.py logs

# Follow exactly WARNING and ERROR without prompting
sudo python3 /opt/auto-monitoring/monitor.py logs --levels WARNING,ERROR --lines 200 --follow

# Follow all monitor logs
journalctl -u auto-monitoring -f -o short-iso
```

`monitor.py logs` filters the Python severity recorded in each message and
keeps traceback continuation lines with the originating process. The service
writes formatted stderr, so journal priority filters (`journalctl -p`) do not
reliably distinguish its Python log levels. `--lines` limits the recent journal
entries inspected **before** severity filtering (100 by default, up to 10000).
If that history starts in the middle of a traceback, lines before its severity
header cannot be classified; increase `--lines` to include the complete record.
The selected levels are exact: include `CRITICAL` to see critical exceptions.
Without a terminal, omitting `--levels` uses WARNING and ERROR without prompting.
This command works even if the monitoring configuration is missing or invalid;
the caller still needs journal read permission (use sudo when needed).

The installation's **Log level** choice remains the minimum severity to
record. Reviewing logs cannot recover messages excluded by that threshold.

The test alert and `monitor.py check` commands also report command failures to
the same logger before returning a non-zero exit code.

---

## 🔐 Security & Hardening

* **Least privilege:** the `auto-monitoring` system user has no shell and only the `systemd-journal` supplementary group — it reads journals, not `/var/log/*`.
* **Immutable config:** `/etc/auto-monitoring/` is `root:root 0755` and `config.ini` is `root:auto-monitoring 0640`. A compromised service can read its config but never rewrite it. `state.json` stays service-owned with mode 0640 inside `/var/lib/auto-monitoring/` (directory mode 0750).
* **State path safeguards:** lock, state, and config reads use no-follow descriptors; state/config reads also traverse parent directories through no-follow descriptors and reject non-regular files. Installer snapshots use no-follow reads, and rollback atomically replaces saved files. A root-run `check` drops privileges to the service user before touching state files.
* **Credential safety:** a webhook bearer token requires `https://`; HTTP redirects are refused so credentials are never forwarded cross-host; tokens are redacted from logs and hidden during prompting (`getpass`).
* **Sandboxed systemd unit:** `NoNewPrivileges`, `ProtectSystem=full`, `ProtectKernel*`, `ProtectClock/Hostname`, `PrivateTmp/PrivateDevices`, `CapabilityBoundingSet=` (empty), `RestrictAddressFamilies` (netlink kept for `ss`), `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute`, and `WatchdogSec=15min` — the daemon pings the watchdog; if it ever hangs, systemd restarts it instead of leaving a blind "active" unit.
* **Self-monitoring:** after N consecutive probe failures the agent alerts that it is blind (and again when it recovers); a hung mount is skipped with a warning instead of blocking the cycle.

---

## ⚠️ Upgrading from pre-2.0.0

* **Logging configuration:** existing configurations without a `[logging]`
  section remain valid and automatically use `level = INFO`.
* **New log destination:** the service writes to the systemd journal instead of
  creating an unmanaged application log file. This avoids duplicate rotation
  policies and keeps crash tracebacks with the service lifecycle.
* **Executable split:** new installations use `monitor.py` for monitoring and
  `install.py` for installation. The old `Auto-Monitoring.py` launcher remains
  available for compatibility.

### Previous 1.1.x upgrade notes

* **Traffic accounting changed:** traffic is now counted on physical interfaces only. On your first post-upgrade day the totals will look smaller — that is the fix for double-counting, not data loss. Set `traffic_physical_only = false` in `[monitoring]` to restore the legacy behavior.
* **Port keys normalized:** wildcard listeners (`0.0.0.0:22`, `[::]:443`) are stored as `*:22` / `*:443`; existing state is migrated automatically and no bogus "port changed" alert fires.
* **Installer permissions:** re-running `install` repairs older layouts (removes the `adm` group membership and re-owns `/etc/auto-monitoring` to root).
* **New installer behavior:** missing packages are *reported* and abort the install unless you pass `--auto-install-deps`; the post-install test alert must succeed (or use `--force`).

---

## 🛠️ Troubleshooting Cheatsheet

Need to debug? Copy and paste these commands.

**Check service health:**
```bash
systemctl status auto-monitoring
```

**View live monitoring logs (follow mode):**
```bash
journalctl -u auto-monitoring -f
```

**Force a manual health check cycle:**
```bash
sudo /usr/bin/python3 /opt/auto-monitoring/monitor.py check
```

**Test your Telegram/Webhook integration:**
```bash
sudo /usr/bin/python3 /opt/auto-monitoring/monitor.py test-alert
```

**Verify the agent's own test suite passes on this host:**
```bash
python3 -m unittest discover -v
```

**Restart the agent (e.g., after a config edit):**
```bash
sudo systemctl restart auto-monitoring
```
*Config edits do not strictly require a restart — the daemon re-reads the config every cycle. A restart only guarantees an immediate reload.*

**Remove everything (service + /opt copy):**
```bash
sudo python3 install.py uninstall
```
*Keeps `/etc/auto-monitoring/config.ini` and `/var/lib/auto-monitoring/` for review; remove them manually if no longer needed.*
