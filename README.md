# 🛡️ Auto-Monitoring System

### ❕ A lightweight, zero-dependency, anti-spam monitoring agent for Linux servers.

![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)
![Systemd](https://img.shields.io/badge/systemd-integrated-brightgreen.svg)
![Zero Dependency](https://img.shields.io/badge/dependencies-0-success.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

**Current release: `2.0.0`**

Designed for DevOps engineers who hate alert fatigue. Auto-Monitoring tracks critical host metrics and operational events, utilizing smart persistence and cooldown logic to ensure you only get notified when something is actually broken. It monitors itself too: a blind probe or a hung daemon is alerted or restarted, never silent.

> **Supported platforms:** the installer targets Linux distributions running systemd as PID 1. The supported matrix is:
>
> | Distribution family | Package manager | Automatic dependency install | Notes |
> | :--- | :--- | :--- | :--- |
> | Debian, Ubuntu | `apt-get` | Yes, with `--auto-install-deps` | Uses the same shared monitoring configuration. |
> | Fedora | `dnf` | Yes, with `--auto-install-deps` | Requires Python 3.8+ and systemd. |
> | Rocky Linux, AlmaLinux | `dnf`, then `yum` | Yes, with `--auto-install-deps` | Uses the shared RHEL-family package mapping. |
> | RHEL, CentOS Stream | `dnf`, then `yum` | Yes, with `--auto-install-deps` | Legacy CentOS Linux is outside the target matrix. |
> | openSUSE Leap, Tumbleweed | `zypper` | Yes, with `--auto-install-deps` | Requires systemd as PID 1. |
> | Arch Linux | `pacman` | No | Install dependencies manually; the installer never runs `pacman -Sy` because it can cause partial upgrades. |
>
> The monitoring configuration is distribution-independent. All targets require Python 3.8+ and systemd as PID 1. The installer reads `/etc/os-release` (falling back to `/usr/lib/os-release`) and selects only the package manager allowed for that distribution family, even when other package-manager binaries are present. A recognized `ID` takes precedence over `ID_LIKE`; derivatives can inherit a known family through `ID_LIKE`. Alpine Linux is not supported because it does not use systemd by default. Unknown distributions are not automatically assigned a package manager, but can still satisfy prerequisites manually.

The matrix describes installer policies, not certification of every distribution
release. Python 3.8+ must be available before the installer starts. Older systemd
versions may ignore newer sandbox directives with a warning. Leap and Tumbleweed,
and RPM systems with SELinux enabled, should each be validated on a real system;
the automated installer tests simulate distribution metadata and package commands.

---

## 🚀 Quick Start

Install directly from the public GitHub repository with one command:

```bash
curl -fsSL https://raw.githubusercontent.com/AriyaMonry/Monitoring/main/install.sh | sudo bash
```

The installer downloads the current `main` source, checks the host, asks before installing any missing system packages, then collects and validates configuration. It installs and starts the hardened `systemd` service. Keep the terminal open to answer the configuration prompts.

If you already cloned the repository, you can run the installer locally:

```bash
sudo python3 install.py install
```

*The installer checks prerequisites for the selected configuration, creates the `systemd` service with a hardened sandbox, and applies least-privilege permissions.*

To allow dependency installation on Debian/Ubuntu, Fedora, Rocky/AlmaLinux,
RHEL/CentOS Stream, or openSUSE, explicitly opt in:

```bash
sudo python3 install.py install --auto-install-deps
```

On Arch Linux, first review and run the manual command below. It includes a full
system upgrade to avoid partial upgrades; the installer never runs it for you.
It covers the default monitoring features and HTTPS alert backends:

```bash
sudo pacman -Syu --needed python systemd iproute2 shadow coreutils ca-certificates
sudo python3 install.py install
```

If dependencies are missing, the installer reports the missing tools and the
package names for the detected family. `--non-interactive` only suppresses
configuration prompts and does not permit package installation. The same
`config.ini` format works across all six target groups.

For unattended installation, prepare `/etc/auto-monitoring/config.ini` first and pass the supported installer flags through the bootstrap script. For example:

```bash
curl -fsSL https://raw.githubusercontent.com/AriyaMonry/Monitoring/main/install.sh | sudo bash -s -- --non-interactive --auto-install-deps
```

Use `--force` only if you intentionally want to proceed with the `stdout` alert backend or a failing test alert. The `stdout` backend sends no remote notifications.

**All CLI commands:**

| Command | Purpose |
| :--- | :--- |
| `install.py install` | Interactive installation (systemd unit, user, config) |
| `install.py uninstall` | Remove the service and `/opt` copy (keeps config and state for review) |
| `monitor.py run` | Start the monitoring daemon (used by the systemd unit) |
| `monitor.py check` | Run one monitoring cycle and exit (auto-drops to the service user when run as root) |
| `monitor.py test-alert` | Send one test alert through the configured backend |
| `python3 -m unittest discover -v` | Run the isolated test files under `tests/` |

The old `Auto-Monitoring.py` path remains as a compatibility launcher, but it
does not contain the monitoring or installation implementation anymore.

**Installer flags:**

| Flag | Purpose |
| :--- | :--- |
| `-y`, `--non-interactive` | Install with existing or default settings, no prompts |
| `--auto-install-deps` | Explicitly consent to installing missing packages (`apt-get`, `dnf`, `yum`, or `zypper`; Arch dependencies remain manual) |
| `--force` | Continue even if the test alert fails or the backend is `stdout` |
| `--version` | Show agent version and state schema version |

For unattended installation, prepare `/etc/auto-monitoring/config.ini` with a
working Telegram or Webhook backend, then use `-y`. This mode never prompts.
The `stdout` backend requires explicit interactive confirmation or `--force`;
closed standard input cannot silently approve it. Missing packages are installed
only with `--auto-install-deps`, after configuration has been validated.

Installation stages the new code before stopping an existing service. A failed
file replacement, service operation, or unforced test alert restores the previous
managed files and service state. Packages and account/group changes are not
rolled back. If recovery itself fails, the installer reports the retained backup
location for manual recovery.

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
*   **Boot Grace:** After a reboot, NTP checks wait 5 minutes before judging time synchronization — a normal boot never emits a "Problem + Restored" pair.
*   **Delivery limits:** the persistent retry queue holds up to 100 ordinary alerts for up to 24 hours. Overflow and expiry are counted, and one separate, coalesced loss-summary notice is retained until the backend accepts it. This makes dropped alerts visible; it does not recover their original contents or guarantee exactly-once delivery.

---

## ⚙️ Capabilities & Default Configurations

All configuration options are available in the interactive installer and saved to `/etc/auto-monitoring/config.ini`. This includes feature switches, thresholds, monitoring intervals and filters, the log level, and credentials for the selected Telegram or Webhook backend. Host information is detected automatically. Invalid answers are re-prompted, and required credentials must be supplied before setup continues.

Run `sudo python3 install.py install` again to reuse or change saved settings. When asked `Change saved configuration?`, press Enter or answer `no` to continue with the saved settings; answer `yes` to edit them. During editing, Enter preserves each saved value, including hidden tokens. For optional interface/port ignore lists and the Webhook bearer token, enter `-` to clear the saved value. Configuration is saved when installation applies the settings; cancelling the prompts leaves the existing file unchanged. Service starts and unattended installation with `-y` reuse saved configuration without prompting.

A safe, secret-free template is available at `config.example.ini`. You can also edit the configuration file directly. The file is re-read **every monitoring cycle** — edits apply without restarting the service.

### Resource Thresholds
| Feature | Default | Description |
| :--- | :--- | :--- |
| 🧠 **CPU / Load** | `80%` | Monitors sustained high CPU utilization and load averages. |
| 💾 **RAM** | `80%` | Detects memory starvation. |
| 🔄 **Swap** | `80%` | Alerts on high swap space usage. |
| 🔁 **Swap Activity** | `500 pages/s` | Alerts on real swap thrashing (pswpin/pswpout rate), separate from sticky swap usage. |
| 💽 **Disk Space** | `80%` | Tracks filesystem capacity across standard mounts. |
| 📁 **Inodes** | `80%` | Prevents "No space left on device" errors due to inode exhaustion. |

*   *Polling Interval:* `120s` | *Persistence:* `3 samples` | *Recovery:* `10 mins`

### Aggregation & Events
| Feature | Default Logic | Description |
| :--- | :--- | :--- |
| 📊 **Network Traffic** | `300 GB / day` | Daily RX/TX quotas — **physical interfaces only by default** (see migration note below). |
| 🌐 **Net Errors** | `12h window`, min 10 events | Aggregates packet errors and drops; single-packet noise is suppressed (`network_error_min`). |
| 🔐 **SSH Failures** | `12h window` | Failed logins and top 5 source IPs; counts each attempt once and is resistant to spoofed usernames in sshd logs. |
| 💀 **OOM Killer** | `Immediate` | Instantly detects Linux Out-Of-Memory events via journald. |
| ⚙️ **Systemd** | `Debounced` | Flags services that remain in a `failed` state (3 samples). |
| 🕐 **Time Sync** | `Debounced` | Alerts if NTP synchronization drops (3 samples + boot grace). |
| 🔌 **Ports** | `Immediate` | Identifies newly opened/closed TCP/UDP listening ports; ignore list configurable (`port_ignore_patterns`). |

### Monitoring Options (new in 1.1.x)
| Key | Default | Description |
| :--- | :--- | :--- |
| `traffic_physical_only` | `true` | Count traffic only on interfaces with a physical device (bonds, VLANs, WireGuard, tailscale, libvirt bridges are virtual layers over a parent NIC — summing both double-counts). |
| `port_ignore_patterns` | *(empty)* | Comma-separated fnmatch patterns for port keys, e.g. `tcp *:5432,udp *:5353`. |
| `network_error_min` | `10` | Minimum total errors/drops per window before a report is sent. |
| `ignore_interfaces` | `lo,docker*,veth*,br-*` | Interfaces excluded from all network accounting. |
| `udp_ephemeral_port_min` | `0` (auto) | UDP ports above this are treated as ephemeral; `65536` tracks all UDP (e.g. WireGuard). |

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
# Follow all monitor logs
journalctl -u auto-monitoring -f -o short-iso

# Show only warnings and errors from this service
journalctl -u auto-monitoring -p warning..alert --since "1 hour ago"

# Show the last crash traceback
journalctl -u auto-monitoring -p err..alert -n 100 --no-pager
```

The test alert and `monitor.py check` commands also report command failures to
the same logger before returning a non-zero exit code.

---

## 🔐 Security & Hardening

* **Least privilege:** the `auto-monitoring` system user has no shell and only the `systemd-journal` supplementary group — it reads journals, not `/var/log/*`.
* **Immutable config:** `/etc/auto-monitoring/` is `root:root 0755` and `config.ini` is `root:auto-monitoring 0640`. A compromised service can read its config but never rewrite it. `state.json` stays service-owned in `/var/lib/auto-monitoring/` (mode 0750).
* **Symlink-proof state handling:** lock files, state, and config are opened with `O_NOFOLLOW` and ownership changes never follow symlinks; a root-run `check` drops privileges to the service user before touching state files.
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
