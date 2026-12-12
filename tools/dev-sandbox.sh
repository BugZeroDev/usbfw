#!/usr/bin/env bash
# ============================================================================
#  tools/dev-sandbox.sh - try the REAL engine + dashboard with FAKE USB devices
#
#  No root, no USB hardware, no installation. Everything lives in /tmp/usbfw-sandbox.
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  The real usbfw-guard / policy engine / CLI / web backend run against a fake
#  /sys tree that contains genuine binary USB descriptors.
#
#     ./tools/dev-sandbox.sh start            build fake devices + start the dashboard
#     ./tools/dev-sandbox.sh plug-badusb      (2nd terminal) plug in a "flash drive + keyboard"
#     ./tools/dev-sandbox.sh plug-drive       (2nd terminal) plug in an ordinary flash drive
#     ./tools/dev-sandbox.sh plug-keyboard    (2nd terminal) plug in an unknown keyboard
#     ./tools/dev-sandbox.sh cli list         run any usbfw command against the sandbox
#     ./tools/dev-sandbox.sh stop             remove the sandbox
#
#  Port: PORT=9000 ./tools/dev-sandbox.sh start     (default 8731)
# ============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=/tmp/usbfw-sandbox
CMD="${1:-start}"

[[ $CMD == start || $CMD == stop ]] && rm -rf "$T"
if [[ $CMD == stop ]]; then pkill -f '[u]sbfw-ui.py' 2>/dev/null; echo "sandbox removed"; exit 0; fi
mkdir -p "$T"
# shellcheck source=tests/fixtures.sh
. "$ROOT/tests/fixtures.sh"       # exports SYSFS_ROOT / USBFW_* pointing into $T and defines mkdev etc.

next_busid() { local n=1; while [[ -e $SYSFS_ROOT/bus/usb/devices/1-$n ]]; do n=$((n+1)); done; echo "1-$n"; }
plug() {   # vid pid serial "descriptor-hex" manufacturer product
    local b; b="$(next_busid)"
    mkdev "$b" "$1" "$2" "$3" removable "$4" "$5" "$6"
    "$GUARD" add "$(devpath "$b")"
    echo "plugged in $b: $6 ($1:$2)  ->  $("$CLI" list --json | python3 -c "import sys,json; d=[x for x in json.load(sys.stdin) if x['busid']=='$b'][0]; print(d['verdict'], '-', d['reason'])")"
}

case "$CMD" in
    start)
        # the fake host controller, so the "Lockdown" indicator has something to show
        hc="$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1"; mkdir -p "$hc"
        echo 0 > "$hc/authorized_default"; ln -sfn "$hc" "$SYSFS_ROOT/bus/usb/devices/usb1"

        plug 0781 5567 "4C530001" "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" SanDisk "Cruzer Blade" >/dev/null
        plug 046d c534 "RCV00417" "$(devdesc 046d c534) $(cfg 2 "$KEYBOARD_IF $MOUSE_IF")" Logitech "Wireless Receiver" >/dev/null
        "$CLI" whitelist add 1-2 >/dev/null; printf 0 > "$hc/1-2/authorized"; "$GUARD" add "$(devpath 1-2)"
        plug 1234 abcd "EVIL0001" "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" Totally "Flash Drive" >/dev/null
        plug 0bda 8153 "NIC00001" "$(devdesc 0bda 8153) $(cfg 2 "$CDC_ECM_IF")" Realtek "USB LAN Adapter" >/dev/null

        PORT="${PORT:-8731}"
        TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        printf '%s\n' "$TOKEN" > "$T/ui.token"
        export USBFW_UI_TOKEN_FILE="$T/ui.token" USBFW_BIN="$CLI"
        echo
        echo "  Sandbox ready in $T  (4 fake devices, real engine)"
        echo
        echo "  Open the dashboard:   http://127.0.0.1:$PORT/#token=$TOKEN"
        echo
        echo "  In a SECOND terminal try:"
        echo "     ./tools/dev-sandbox.sh plug-badusb"
        echo "     ./tools/dev-sandbox.sh cli list"
        echo "  Press Ctrl+C here to stop."
        echo
        exec python3 "$ROOT/ui/usbfw-ui.py" --port "$PORT"
        ;; #  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
    plug-badusb)   pid="$(printf '%04x' $((RANDOM % 50000 + 4096)))"
                   plug dead "$pid" "BAD$RANDOM" "$(devdesc dead "$pid") $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" Generic "USB Flash Disk" ;;
    plug-drive)    plug 0951 1666 "KT$RANDOM" "$(devdesc 0951 1666) $(cfg 1 "$STORAGE_IF")" Kingston "DataTraveler" ;;
    plug-keyboard) plug 413c 2113 "DELL$RANDOM" "$(devdesc 413c 2113) $(cfg 1 "$KEYBOARD_IF")" Dell "USB Keyboard" ;;
    cli)           shift; exec "$CLI" "$@" ;;
    *)             sed -n '2,19p' "$0"; exit 2 ;;
esac
