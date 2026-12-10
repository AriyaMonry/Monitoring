#!/usr/bin/env bash
set -Eeuo pipefail

# Installation runs privileged commands; use only system administrator paths.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

REPOSITORY="AriyaMonry/Monitoring"
BRANCH="main"
ARCHIVE_URL="https://github.com/${REPOSITORY}/archive/refs/heads/${BRANCH}.tar.gz"

COLOR_CYAN="" COLOR_GREEN="" COLOR_YELLOW="" COLOR_RESET=""
COLOR_ERROR="" COLOR_ERROR_RESET=""
if [[ -t 1 && "${TERM:-dumb}" != dumb && -z "${NO_COLOR+x}" ]]; then
    COLOR_CYAN=$'\033[1;36m'
    COLOR_GREEN=$'\033[1;32m'
    COLOR_YELLOW=$'\033[33m'
    COLOR_RESET=$'\033[0m'
fi
if [[ -t 2 && "${TERM:-dumb}" != dumb && -z "${NO_COLOR+x}" ]]; then
    COLOR_ERROR=$'\033[1;31m'
    COLOR_ERROR_RESET=$'\033[0m'
fi

usage() {
    cat <<'HELP'
Auto-Monitoring | Linux host monitoring installer

Usage: sudo bash install.sh [options]

  -y, --yes, --non-interactive  Use existing or default settings without prompts
  --auto-install-deps          Allow installation of missing system packages
  --force                      Continue if the test alert fails or uses stdout
  -h, --help                   Show this help and exit

Interactive setup reads from /dev/tty, including when piped from curl.
Prepare /etc/auto-monitoring/config.ini before unattended installation.
HELP
}

step() {
    CURRENT_STAGE="$2"
    printf '\n%s  [%s/5] %s%s\n' "$COLOR_CYAN" "$1" "$2" "$COLOR_RESET"
}

success() {
    printf '%s    [+] %s%s\n' "$COLOR_GREEN" "$1" "$COLOR_RESET"
}

fail() {
    printf '\n%s  [!] %s%s\n' "$COLOR_ERROR" "$1" "$COLOR_ERROR_RESET" >&2
    exit "${2:-1}"
}

cleanup() {
    if [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT
trap 'fail "Installation interrupted. Run the installer again when ready." 130' INT
trap 'fail "Installation terminated. Run the installer again when ready." 143' TERM
trap 'INSTALL_EXIT_STATUS=$?; fail "Installation stopped during ${CURRENT_STAGE:-startup}. Review the output above and retry." "$INSTALL_EXIT_STATUS"' ERR

NON_INTERACTIVE=0
AUTO_INSTALL_DEPS=0
for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        -y|--yes|--non-interactive) NON_INTERACTIVE=1 ;;
        --auto-install-deps) AUTO_INSTALL_DEPS=1 ;;
    esac
done

printf '\n%s  AUTO-MONITORING%s\n' "$COLOR_CYAN" "$COLOR_RESET"
printf '  Linux host monitoring | Guided installation\n'
printf '  --------------------------------------------------------\n'
printf '  Source  github.com/%s\n  Branch  %s\n' "$REPOSITORY" "$BRANCH"

step 1 "Check installation requirements"
if [[ "${EUID}" -ne 0 ]]; then
    fail "Root privileges are required. Run this installer with sudo."
fi

if [[ "$(uname -s)" != "Linux" || ! -d /run/systemd/system ]]; then
    fail "This installer requires Linux with systemd running as PID 1."
fi

command -v systemctl >/dev/null 2>&1 || fail "systemctl was not found. Install and start systemd before retrying."
command -v python3 >/dev/null 2>&1 || fail "python3 was not found. Install Python 3.8 or later before retrying."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
    || fail "Python 3.8 or later is required. Upgrade Python before retrying."
command -v curl >/dev/null 2>&1 || fail "curl was not found. Install curl to download the source archive."
command -v tar >/dev/null 2>&1 || fail "tar was not found. Install tar to extract the source archive."

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    if ! ( : <> /dev/tty ) 2>/dev/null; then
        fail "No interactive terminal is available. Prepare config.ini and use --non-interactive."
    fi
fi
success "Linux, systemd, Python, and download tools are available."

if [[ "$AUTO_INSTALL_DEPS" -eq 0 && "$NON_INTERACTIVE" -eq 0 ]]; then
    printf '\n%s  Allow installation of missing system packages? [y/N] %s' \
        "$COLOR_YELLOW" "$COLOR_RESET" > /dev/tty
    read -r ANSWER < /dev/tty || fail "No response received. Installation cancelled before downloading any files."
    if [[ "$ANSWER" =~ ^[Yy]([Ee][Ss])?$ ]]; then
        set -- "$@" --auto-install-deps
        AUTO_INSTALL_DEPS=1
    fi
fi

step 2 "Download source archive"
umask 077
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/auto-monitoring-install.XXXXXX")"
curl --fail --location --silent --show-error \
    --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 15 --max-time 300 \
    "$ARCHIVE_URL" --output "$WORK_DIR/source.tar.gz" \
    || fail "Unable to download the source archive. Check your network connection and GitHub availability, then retry."
success "Source archive downloaded."

step 3 "Extract and validate source files"
tar -xzf "$WORK_DIR/source.tar.gz" --strip-components=1 -C "$WORK_DIR" \
    || fail "Unable to extract the source archive. Verify tar support and available disk space, then retry."
[[ -f "$WORK_DIR/install.py" ]] || fail "The downloaded archive is missing install.py. Verify the repository and branch."
[[ -d "$WORK_DIR/auto_monitoring" ]] || fail "The downloaded archive is missing auto_monitoring/. Verify the repository and branch."
success "Installer and monitoring package are ready."

step 4 "Configure and install the service"
INSTALL_ARGS=(install "$@")
if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    AUTO_MONITORING_BOOTSTRAP=1 python3 "$WORK_DIR/install.py" "${INSTALL_ARGS[@]}" < /dev/tty
else
    AUTO_MONITORING_BOOTSTRAP=1 python3 "$WORK_DIR/install.py" "${INSTALL_ARGS[@]}" < /dev/null
fi

step 5 "Verify service status"
if ! systemctl is-active --quiet auto-monitoring; then
    fail "The service was installed but is not active. Inspect logs with: journalctl -u auto-monitoring -n 50 --no-pager"
fi
success "Auto-Monitoring is running."
printf '\n'
