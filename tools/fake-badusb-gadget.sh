#!/usr/bin/env bash
# ============================================================================
#  tools/fake-badusb-gadget.sh     (TEST TOOL - enumeration only, sends NO keystrokes)
#
#  Creates a USB *gadget* that presents itself as "Flash Drive + Keyboard" - the
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  descriptor layout of a BadUSB device - so you can watch the firewall react.
#  It defines a boot-protocol keyboard interface but never writes a single HID
#  report, so nothing is ever typed.
#
#  Two ways to use it:
#   A) Hardware: a Raspberry Pi Zero / Pi 4 / BeagleBone (USB-device-capable) plugged
#      into the PC that runs usbfw.   sudo ./fake-badusb-gadget.sh up
#   B) Single machine: Linux kernel with the dummy_hcd + libcomposite modules.  The
#      gadget is attached to a *virtual* host controller on the same box (loopback).
#                                        sudo ./fake-badusb-gadget.sh up --loopback
#
#     sudo ./fake-badusb-gadget.sh up [--loopback]
#     sudo ./fake-badusb-gadget.sh down
# ============================================================================
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }

G=/sys/kernel/config/usb_gadget/usbfw_demo
IMG=/var/tmp/usbfw-demo.img

up() {
    modprobe libcomposite
    if [[ ${1:-} == --loopback ]]; then
        modprobe dummy_hcd
        # The virtual host controller just appeared with authorized_default=1.
        # Lock it BEFORE the gadget is bound, so the device starts unauthorized.
        command -v usbfw >/dev/null && usbfw lockdown on
        sleep 0.5
    fi
    mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config

    mkdir -p "$G"
    echo 0x1209 > "$G/idVendor"      # pid.codes test VID/PID (1209:0001) - not a real vendor
    echo 0x0001 > "$G/idProduct"
    echo 0x0200 > "$G/bcdUSB"
    mkdir -p "$G/strings/0x409"
    echo "DEMO-0001"             > "$G/strings/0x409/serialnumber"
    echo "usbfw demo"            > "$G/strings/0x409/manufacturer"
    echo "Totally A Flash Drive" > "$G/strings/0x409/product"
    mkdir -p "$G/configs/c.1/strings/0x409"
    echo "Storage+Keyboard"      > "$G/configs/c.1/strings/0x409/configuration"
    echo 100 > "$G/configs/c.1/MaxPower"

    # function 1: mass storage (a small FAT image)
    if [[ ! -f $IMG ]]; then
        truncate -s 16M "$IMG"
        command -v mkfs.vfat >/dev/null && mkfs.vfat -n DEMO "$IMG" >/dev/null || true
    fi
    mkdir -p "$G/functions/mass_storage.usb0"
    echo 1     > "$G/functions/mass_storage.usb0/stall"
    echo "$IMG" > "$G/functions/mass_storage.usb0/lun.0/file"

    # function 2: HID boot keyboard (standard 63-byte report descriptor; never used)
    mkdir -p "$G/functions/hid.usb0"
    echo 1 > "$G/functions/hid.usb0/protocol"       # 1 = keyboard
    echo 1 > "$G/functions/hid.usb0/subclass"       # 1 = boot interface
    echo 8 > "$G/functions/hid.usb0/report_length"
    printf '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x05\x75\x01\x05\x08\x19\x01\x29\x05\x91\x02\x95\x01\x75\x03\x91\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0' \
        > "$G/functions/hid.usb0/report_desc"

    ln -sf "$G/functions/mass_storage.usb0" "$G/configs/c.1/"
    ln -sf "$G/functions/hid.usb0"          "$G/configs/c.1/"

    # bind to the first USB device controller: the device now "plugs in"
    ls /sys/class/udc | head -n1 > "$G/UDC"
    echo "Gadget is up. Now run:   sudo usbfw list      and      sudo usbfw log 5"
    echo "Kernel view:             dmesg | tail      (look for 'Device is not authorized for usage')"
} #  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.

down() {
    [[ -d $G ]] || { echo "nothing to remove"; return; }
    echo "" > "$G/UDC" 2>/dev/null || true
    rm -f "$G"/configs/c.1/mass_storage.usb0 "$G"/configs/c.1/hid.usb0
    rmdir "$G"/configs/c.1/strings/0x409 "$G"/configs/c.1 \
          "$G"/functions/mass_storage.usb0 "$G"/functions/hid.usb0 \
          "$G"/strings/0x409 "$G" 2>/dev/null || true
    modprobe -r dummy_hcd 2>/dev/null || true
    echo "Gadget removed."
}

case "${1:-}" in
    up)   up "${2:-}" ;;
    down) down ;;
    *)    echo "usage: $0 up [--loopback] | down"; exit 2 ;;
esac
