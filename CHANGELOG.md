# Changelog

All notable changes to Auto-Monitoring are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and versions follow semver.

## [Unreleased]

### Added
- Keyboard radio menus for fixed installer choices, including private/group
  Telegram destinations, with numbered prompts on plain terminals.
- Automatic `-100` expansion for bare supergroup IDs, preservation of complete
  negative IDs, and bot setup guidance for private chats and groups.
- `monitor.py logs` with checkbox selection of exact Python severities,
  `--levels`, `--lines`, and `--follow`; traceback continuations remain visible.

### Changed
- Reworked the README opening around the agent's distinctive capabilities,
  followed by a concise Quick Start and dedicated Linux distribution and
  installation guides.
- Clarified zero third-party Python dependencies, Arch's manual prerequisites,
  optional load monitoring, polling-based event detection, and state path
  safeguards in the README.

### Fixed
- Allow first-time installation when `systemctl is-enabled` reports a missing
  service only on stderr; confirm `LoadState=not-found` before changing files.
- Repair code ownership and permissions independently of the bootstrap's
  `umask 077`, including fresh installations and restrictive source modes.
- Preserve Python 3.8 compatibility in failed-service incident handling.
- Read config/state and installer snapshots without following symlinks; restore
  rollback files atomically, reject FIFOs, and recover invalid state encoding.
- Keep ordinary alert/recovery messages in FIFO order through backoff, and bound
  each flush by message count and elapsed time. Bound filesystem waiting across
  mounts and prioritize previously deferred mounts on subsequent cycles.
- Treat missing vmstat counters as probe failures and preserve the last valid
  counter timestamp, preventing false swap activity and false recoveries.
- Track failures for executed load, swap-activity and reboot probes; require an
  observed success before announcing recovery and break incident continuity
  after missing samples. Keep valid settings when config reload fails.
- Distinguish IPv4/IPv6 listener changes, migrate old port baselines, retain
  existing ignore patterns, and reject incomplete socket snapshots.
- Count SSH failures with whitespace in usernames and explicitly identify
  partial source rankings when the bounded IP table omits attempts.
- Harden bootstrap PATH, terminal checks and HTTPS redirects, and redact backend
  credentials from delivery errors.
- Keep journal, systemd, time-sync, and port probe exceptions isolated so later
  probes and blindness tracking still run.
- Treat state and outbox checkpoint failures as unsuccessful monitoring cycles,
  while still attempting the final state save.
- Report daemon health through systemd status and exit nonzero after three
  consecutive failed cycles so the service can restart.
- Require explicit consent for stdout-only installation; non-interactive mode
  never prompts and closed input cannot approve silent monitoring.
- Validate configuration before checking or installing feature-specific
  dependencies, including CA certificates for external alert backends.
- Stage installation files and restore the previous managed installation and
  service state when replacement, startup, or the unforced test alert fails.
- Record alert overflow and expiry, retaining one coalesced loss-summary notice
  outside the bounded ordinary backlog until delivery succeeds.

### Verification
- Added a local-archive bootstrap-to-installer test, permission and rollback
  regressions, probe continuity, address-family migration, ordered/bounded
  delivery, transport credential handling, and file-read safety checks.
- Added isolated regression tests for monitoring failures, persistence,
  unattended installation, rollback, and alert-loss accounting. Actual systemd
  deployment and outbound delivery still require a server or disposable VM test.

## [2.0.0] - 2026-10-23

### Added
- Professional application logging with a consistent ISO-8601 format:
  timestamp, level, logger name, process ID, and message.
- Configurable log level through the new `[logging]` section in
  `/etc/auto-monitoring/config.ini`; supported levels are `DEBUG`, `INFO`,
  `WARNING`, `ERROR`, and `CRITICAL`.
- Process and worker-thread crash hooks that write uncaught exception tracebacks
  to the logger before termination.
- Explicit monitoring-cycle completion logs: successful cycles are `INFO`,
  degraded cycles are `WARNING`, and cycle crashes include a traceback.
- Explicit `StandardOutput=journal`, `StandardError=journal`, and
  `SyslogIdentifier=auto-monitoring` settings in the systemd unit.
- Independent logging tests covering formatting, invalid levels, and crash
  traceback visibility.

### Changed
- Split the monitoring executable (`monitor.py`) from the installation lifecycle
  (`install.py`) and exposed configuration through `auto_monitoring.config`.
- Moved the implementation into the importable `auto_monitoring` package while
  keeping `Auto-Monitoring.py` as a compatibility launcher.
- Added independent test files under `tests/` so configuration, monitoring, and
  CLI boundaries can be checked without running the installer or daemon.
- Updated the application version to `2.0.0`.

### Operational behavior
- Existing configuration files without `[logging]` continue to work and default
  to `INFO` logging.
- The service continues to use `Restart=on-failure`; crashes are now visible in
  the journal with a complete traceback before systemd restarts the process.
- No application log file or third-party logging dependency was introduced;
  systemd journal remains the single managed log destination.

### Verification
- `python3 -m unittest discover -v` passes all project tests.
- `python3 Auto-Monitoring.py selftest` passes the deterministic built-in suite.

## [1.1.1] - 2026-10-21

### Changed
- **Hardened systemd unit** (behavior-preserving): added `PrivateDevices`, `ProtectKernelTunables`,
  `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`,
  `ProtectHostname`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`,
  `RestrictNamespaces`, `RestrictRealtime`, `LockPersonality`, `CapabilityBoundingSet=` (empty),
  `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`. `AF_NETLINK` is
  intentionally allowed so the `ss` child process keeps working; all directives were checked
  against the agent's real probe paths (read-only /proc and /sys, outbound HTTPS, journal files).

### Removed
- `compute_systemd_state()` — dead code since failed units moved to the debounced incident
  tracker in 1.1.0.
- 32-bit counter wrap handling (`COUNTER_WRAP_32`) — all supported targets are 64-bit where
  interface counters never wrap; a backwards counter is now always treated as a reset
  (selftest updated).

## [1.1.0] - 2026-10-21

Security and correctness revision (P0–P4). Full details in `REVISION-REPORT.md`.

### Security
- Symlink attacks on state/config paths blocked: `O_NOFOLLOW` lock open, lstat-verified
  no-follow chown, symlink refusal in `load_state`/`load_config`/`state_lock`, and root
  `check` drops privileges to the service user.
- Webhook bearer tokens require `https://`; HTTP redirects are refused (credentials are
  never forwarded to a redirect target); Telegram token redaction retained.
- Least privilege: service user no longer joins `adm` (systemd-journal only);
  `/etc/auto-monitoring` is root-owned, `config.ini` `root:auto-monitoring 0640`; installer
  repairs older layouts.
- Token prompts hidden via `getpass`; secrets redacted from error logs.

### Fixed (data loss / correctness)
- Per-probe exception isolation; state saved in `finally` (a mid-cycle crash can no longer
  discard window/cursor/outbox updates); alert delivery catches all exceptions.
- `load_state`: transient `OSError` (EIO/EMFILE) skips the cycle without touching the file;
  only true corruption (JSON/schema) triggers backup-and-reset.
- SSH counting: one count per attempt (preauth "Invalid user" and "max auth attempts" lines
  excluded); source IP taken from the LAST `from <ip> port <N>` occurrence — spoofed
  usernames can no longer mis-attribute attacks.
- Traffic counted on physical interfaces only by default (`traffic_physical_only`), fixing
  double-counting on bonds/VLANs/WireGuard/libvirt.
- Listening-port keys normalized between `ss` and the /proc/net fallback (`*:22` form);
  legacy state re-normalized on load; no bogus "port changed" alerts.
- `cpu_usage_percent` returns None on negative idle deltas instead of a false 100%.
- statvfs on hung mounts runs with a hard timeout; failed mounts stay listed (no silent
  incident pruning) and count as probe failures.
- Journal re-anchor no longer silent: a "Journal Gap" alert fires; all external commands
  run with `LC_ALL=C`.

### Added
- Self-monitoring: "probe blind" / "probe recovered" alerts after N consecutive failures.
- systemd watchdog (`WatchdogSec=15min`) fed via raw-socket sd_notify, chunked pings in the
  sleep loop.
- Container awareness (Docker/Podman/LXC/K8s detection, lxcfs check, cgroup quota-aware
  load%).
- Swap thrashing detection via pswpin/pswpout rate (`swap_rate_pages_per_s`).
- Debounces: NTP desync (3 samples + 300s boot grace) and systemd failed units.
- Port ignore patterns (`port_ignore_patterns`) and network error threshold
  (`network_error_min`).
- Installer: `uninstall` command, rollback on failure, `--auto-install-deps` consent gate,
  `--force`, `--version`, Python ≥3.8 and systemd-PID-1 checks, feature-aware prerequisite
  checks, loud warning for `stdout` backend in non-interactive installs, non-zero exit when
  the post-install test alert fails.

### Removed
- Automatic package installation without consent; pacman/apk auto-install support (manual
  instructions instead); Alpine from the supported list (no systemd).

## [1.0.0] - 2026-10-16

Initial single-file agent: resource monitoring (CPU/load/RAM/swap/disk/inode) with debounced
incidents, daily traffic accounting, network error windows, SSH failure summaries with bounded
state, OOM detection, systemd failed-unit tracking, reboot detection, NTP checks, listening-port
change detection (`ss` + /proc fallback), crash-safe state persistence with flock, persistent
alert outbox with exponential backoff (stdout/Telegram/webhook), and an interactive systemd
installer with dedicated service user.
