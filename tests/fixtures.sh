#!/usr/bin/env bash
# shellcheck shell=bash disable=SC2034
# ============================================================================
#  tests/fixtures.sh - fake /sys/bus/usb tree + hand-assembled USB descriptors
#  Sourced by run_tests.sh and test_ui.sh.  Expects $ROOT and $T to be set.
# Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
# ============================================================================
export SYSFS_ROOT="$T/sys" USBFW_ETC="$T/etc" USBFW_RUN="$T/run" USBFW_LOG="$T/usbfw.log"
export USBFW_TEST=1 USBFW_NO_SYSLOG=1
mkdir -p "$USBFW_ETC" "$SYSFS_ROOT/bus/usb/devices"
GUARD="$ROOT/bin/usbfw-guard"; CLI="$ROOT/bin/usbfw"

# ---------------------------------------------------------------- fixtures ---
hex2bin() { local b; : > "$2"; for b in $1; do printf "\\x$b"; done >> "$2"; }
le16()    { echo "${1:2:2} ${1:0:2}"; }                      # "0781" -> "81 07"

devdesc() { echo "12 01 00 02 00 00 00 40 $(le16 "$1") $(le16 "$2") 00 01 01 02 03 01"; }   # VID PID
devdesc_hub() { echo "12 01 00 02 09 00 01 40 $(le16 "$1") $(le16 "$2") 00 01 00 00 00 01"; }
cfg() {                                                        # <num-interfaces> "<body hex>"
    local body="$2" total; total=$(( $(wc -w <<<"$2") + 9 ))
    printf '09 02 %02x %02x %02x 01 00 80 32 %s' $((total & 255)) $((total >> 8)) "$1" "$body"
}
STORAGE_IF="09 04 00 00 02 08 06 50 00  07 05 81 02 00 02 00  07 05 02 02 00 02 00"
KEYBOARD_IF="09 04 01 00 01 03 01 01 00  09 21 11 01 00 01 22 3f 00  07 05 83 03 08 00 0a"
MOUSE_IF="09 04 02 00 01 03 01 02 00  09 21 11 01 00 01 22 34 00  07 05 84 03 04 00 0a"
CDC_ECM_IF="09 04 00 00 01 02 06 00 00  07 05 83 03 10 00 0a  09 04 01 00 00 0a 00 00 00"
HUB_IF="09 04 00 00 01 09 00 00 00  07 05 81 03 01 00 0c"
AUDIO_IF="09 04 00 00 00 01 01 00 00"

mkdev() {   # busid vid pid serial removable "descriptor-hex"  [manufacturer product]
    local d="$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/$1"
    mkdir -p "$d"
    printf '%s\n' "$2" > "$d/idVendor"; printf '%s\n' "$3" > "$d/idProduct"
    printf '%s\n' "$4" > "$d/serial";   printf '%s\n' "$5" > "$d/removable"
    printf '%s\n' "${7:-ACME}" > "$d/manufacturer"; printf '%s\n' "${8:-Gadget}" > "$d/product"
    printf '0\n' > "$d/authorized"
    hex2bin "$6" "$d/descriptors"
    ln -sfn "$d" "$SYSFS_ROOT/bus/usb/devices/$1"
} # Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
devpath()  { echo "/devices/pci0000:00/0000:00:14.0/usb1/$1"; }
auth()     { tr -d '\n' < "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/$1/authorized"; }
runguard() { "$GUARD" add "$(devpath "$1")"; }
logtail()  { tail -n 1 "$USBFW_LOG"; }
reset_conf(){ rm -f "$USBFW_ETC/usbfw.conf" "$USBFW_ETC/whitelist.conf" "$USBFW_LOG"; rm -rf "$USBFW_RUN"; }

