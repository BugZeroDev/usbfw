#!/usr/bin/env bash
# ============================================================================
#  install.sh  -  install / uninstall the BadUSB & Peripheral Hardware Firewall
#
#    sudo ./install.sh              install; start in AUDIT mode (safe first run)
#    sudo ./install.sh --enforce    install and enforce immediately
#    sudo ./install.sh --no-ui      skip the web dashboard
#    sudo ./install.sh --uninstall  remove everything (keeps /etc/usbfw unless --purge)
#
#  Why audit first?  If your keyboard/mouse are USB and the whitelist is empty,
#  enforcing mode could leave you with no input device.  Audit mode authorizes
#  everything but logs what *would* be blocked; then:
#       sudo usbfw whitelist current      # trust what is plugged in now
#       sudo sed -i 's/^MODE=.*/MODE=enforce/' /etc/usbfw/usbfw.conf
# ============================================================================
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"

SBIN=/usr/local/sbin
LIBDIR=/usr/local/lib/usbfw
ETC=/etc/usbfw
RULES=/etc/udev/rules.d/85-usbfw.rules
UNIT=/etc/systemd/system/usbfw-lockdown.service
UI_UNIT=/etc/systemd/system/usbfw-ui.service

[[ $EUID -eq 0 ]] || { echo "Please run as root: sudo $0 $*" >&2; exit 1; }

uninstall() {
    echo "[*] Stopping and removing services"
    systemctl disable --now usbfw-ui.service 2>/dev/null || true
    systemctl disable --now usbfw-lockdown.service 2>/dev/null || true
    "$SBIN/usbfw" lockdown off 2>/dev/null || true
    rm -f "$UI_UNIT" "$UNIT" "$RULES" "$SBIN"/usbfw "$SBIN"/usbfw-guard "$SBIN"/usbfw-mount
    rm -rf "$LIBDIR"
    [[ ${1:-} == --purge ]] && rm -rf "$ETC" /var/log/usbfw.log
    systemctl daemon-reload 2>/dev/null || true
    udevadm control --reload-rules 2>/dev/null || true
    echo "[+] Uninstalled. (config kept in $ETC unless --purge was given)"
}

MODE_WANTED=audit
WITH_UI=yes
DO_UNINSTALL=no
PURGE=""
for arg in "$@"; do
    case "$arg" in
        --uninstall) DO_UNINSTALL=yes ;;
        --purge)     DO_UNINSTALL=yes; PURGE="--purge" ;;
        --enforce)   MODE_WANTED=enforce ;;
        --no-ui)     WITH_UI=no ;;
        -h|--help)   sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done
[[ $DO_UNINSTALL == yes ]] && { uninstall "$PURGE"; exit 0; }

echo "[*] Checking dependencies"
missing=()
for t in bash od sha256sum flock findmnt blkid mount umount udevadm systemd-run logger; do
    command -v "$t" >/dev/null 2>&1 || missing+=("$t")
done
if ((${#missing[@]})); then
    echo "    missing: ${missing[*]}  (Debian/Ubuntu: apt install util-linux udev systemd coreutils)" >&2
    exit 1
fi
if [[ $WITH_UI == yes ]] && ! command -v python3 >/dev/null 2>&1; then
    echo "    python3 not found: the web dashboard needs it (install python3 or use --no-ui)" >&2; exit 1
fi
[[ -d /sys/bus/usb ]] || echo "    warning: /sys/bus/usb not present (VM without USB controller?) - install continues"

echo "[*] Installing files"
install -d -m 0755 "$LIBDIR" "$ETC" /var/lib/usbfw
install -m 0644 "$SRC/lib/usbfw-lib.sh"            "$LIBDIR/usbfw-lib.sh"
install -m 0755 "$SRC/bin/usbfw"                   "$SBIN/usbfw"
install -m 0755 "$SRC/bin/usbfw-guard"             "$SBIN/usbfw-guard"
install -m 0755 "$SRC/bin/usbfw-mount"             "$SBIN/usbfw-mount"
[[ -e $ETC/usbfw.conf ]]    || install -m 0644 "$SRC/etc/usbfw.conf"    "$ETC/usbfw.conf"
[[ -e $ETC/whitelist.conf ]] || install -m 0600 "$SRC/etc/whitelist.conf" "$ETC/whitelist.conf"
install -m 0644 "$SRC/udev/85-usbfw.rules"          "$RULES"
install -m 0644 "$SRC/systemd/usbfw-lockdown.service" "$UNIT"
if [[ $WITH_UI == yes ]]; then
    install -d -m 0755 "$LIBDIR/ui"
    install -m 0755 "$SRC/ui/usbfw-ui.py" "$LIBDIR/ui/usbfw-ui.py"
    install -m 0644 "$SRC/ui/index.html" "$SRC/ui/app.js" "$SRC/ui/style.css" "$LIBDIR/ui/"
    install -m 0644 "$SRC/systemd/usbfw-ui.service" "$UI_UNIT"
    if [[ ! -s $ETC/ui.token ]]; then                       # random 192-bit access token, root-only
        (umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ETC/ui.token"; echo >> "$ETC/ui.token")
    fi
    chmod 0600 "$ETC/ui.token"
fi
mkdir -p /media/usbfw
touch /var/log/usbfw.log; chmod 0640 /var/log/usbfw.log

sed -i "s/^MODE=.*/MODE=$MODE_WANTED/" "$ETC/usbfw.conf"

echo "[*] Whitelisting devices that are plugged in right now (so you are not locked out)"
"$SBIN/usbfw" whitelist current || true

echo "[*] Activating"
udevadm control --reload-rules
systemctl daemon-reload
systemctl enable --now usbfw-lockdown.service
if [[ $WITH_UI == yes ]]; then systemctl enable --now usbfw-ui.service; fi

cat <<EOF

[+] Installed. Mode: $MODE_WANTED

    sudo usbfw ui             open the web dashboard (http://127.0.0.1:8731, token-protected)
    sudo usbfw status         overview
    sudo usbfw list           devices + verdicts
    sudo usbfw log -f         live log
    sudo usbfw panic          emergency: disable lockdown, authorize everything

EOF
if [[ $MODE_WANTED == audit ]]; then
    echo "    Currently in AUDIT mode: nothing is blocked yet. When 'usbfw list' looks right:"
    echo "      sudo sed -i 's/^MODE=.*/MODE=enforce/' $ETC/usbfw.conf && sudo usbfw scan"
fi
echo
echo "    Hardening tip (boot-time devices): add  usbcore.authorized_default=2  (or 0)  to the kernel command line."
