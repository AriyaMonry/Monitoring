#!/usr/bin/env bash
set -Eeuo pipefail

# Installation runs privileged commands; use only system administrator paths.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

REPOSITORY="AriyaMonry/Monitoring"
BRANCH="main"
ARCHIVE_URL="https://github.com/${REPOSITORY}/archive/refs/heads/${BRANCH}.tar.gz"

if [[ -t 2 && -z "${NO_COLOR:-}" ]]; then
    COLOR_CYAN=$'\033[1;36m'
    COLOR_GREEN=$'\033[1;32m'
    COLOR_YELLOW=$'\033[1;33m'
    COLOR_RED=$'\033[1;31m'
    COLOR_RESET=$'\033[0m'
else
    COLOR_CYAN=""
    COLOR_GREEN=""
    COLOR_YELLOW=""
    COLOR_RED=""
    COLOR_RESET=""
fi

step() {
    printf '\n%s%s%s %s\n' "$COLOR_CYAN" "$1" "$COLOR_RESET" "$2"
}

fail() {
    printf '\n%s✖ %s%s\n' "$COLOR_RED" "$1" "$COLOR_RESET" >&2
    exit 1
}

cleanup() {
    if [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT

if [[ "${EUID}" -ne 0 ]]; then
    fail "لطفاً دستور را با sudo اجرا کنید."
fi

if [[ "$(uname -s)" != "Linux" || ! -d /run/systemd/system ]]; then
    fail "این نصب‌کننده به لینوکس دارای systemd نیاز دارد."
fi

command -v systemctl >/dev/null 2>&1 || fail "systemctl پیدا نشد؛ systemd را بررسی کنید."
command -v python3 >/dev/null 2>&1 || fail "Python 3 پیدا نشد."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
    || fail "Python 3.8 یا جدیدتر لازم است."
command -v curl >/dev/null 2>&1 || fail "curl برای دریافت فایل‌های نصب لازم است."
command -v tar >/dev/null 2>&1 || fail "tar برای بازکردن بستهٔ نصب لازم است."

NON_INTERACTIVE=0
AUTO_INSTALL_DEPS=0
for arg in "$@"; do
    case "$arg" in
        -y|--yes|--non-interactive) NON_INTERACTIVE=1 ;;
        --auto-install-deps) AUTO_INSTALL_DEPS=1 ;;
    esac
done

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    if ! ( : <> /dev/tty ) 2>/dev/null; then
        fail "ترمینال تعاملی در دسترس نیست؛ تنظیمات را آماده کنید و --non-interactive را بدهید."
    fi
fi

step "✨" "آماده‌سازی نصب‌کنندهٔ Auto-Monitoring"
printf '   مخزن: https://github.com/%s (شاخهٔ %s)\n' "$REPOSITORY" "$BRANCH"

if [[ "$AUTO_INSTALL_DEPS" -eq 0 && "$NON_INTERACTIVE" -eq 0 ]]; then
    printf '\n%s📦 در صورت نیاز، اجازهٔ نصب بسته‌های سیستمی را می‌دهید؟ [y/N] %s' \
        "$COLOR_YELLOW" "$COLOR_RESET" > /dev/tty
    read -r ANSWER < /dev/tty || fail "دریافت پاسخ لغو شد؛ هیچ بسته‌ای نصب نشد."
    if [[ "$ANSWER" =~ ^[Yy]([Ee][Ss])?$ ]]; then
        set -- "$@" --auto-install-deps
        AUTO_INSTALL_DEPS=1
    fi
fi

step "📥" "دریافت نسخهٔ عمومی از GitHub"
umask 077
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/auto-monitoring-install.XXXXXX")"
curl --fail --location --silent --show-error \
    --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 15 --max-time 300 \
    "$ARCHIVE_URL" --output "$WORK_DIR/source.tar.gz"

step "🧩" "آماده‌سازی و اعتبارسنجی فایل‌ها"
tar -xzf "$WORK_DIR/source.tar.gz" --strip-components=1 -C "$WORK_DIR"
[[ -f "$WORK_DIR/install.py" ]] || fail "install.py در بستهٔ دریافت‌شده پیدا نشد."
[[ -d "$WORK_DIR/auto_monitoring" ]] || fail "کد auto_monitoring در بسته پیدا نشد."

step "⚙️" "پیکربندی، نصب و راه‌اندازی سرویس systemd"
INSTALL_ARGS=(install "$@")
if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    python3 "$WORK_DIR/install.py" "${INSTALL_ARGS[@]}" < /dev/tty
else
    python3 "$WORK_DIR/install.py" "${INSTALL_ARGS[@]}" < /dev/null
fi

step "🔎" "بررسی وضعیت سرویس"
if ! systemctl is-active --quiet auto-monitoring; then
    fail "سرویس نصب شد اما در وضعیت active نیست؛ با journalctl -u auto-monitoring علت را بررسی کنید."
fi

printf '\n%s🚀 Auto-Monitoring نصب و راه‌اندازی شد.%s\n' "$COLOR_GREEN" "$COLOR_RESET"
printf '   گزارش‌ها: journalctl -u auto-monitoring -f\n'
