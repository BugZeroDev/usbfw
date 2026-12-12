#!/usr/bin/env bash
# ============================================================================
#  tests/mount_integration.sh   (needs root, losetup, mkfs.vfat, mkfs.ext4)
#
#  Real kernel test for the storage half of the project: creates filesystem
#  images, attaches them as loop block devices, runs usbfw-mount on them and
#  verifies what the kernel actually enforces (noexec / nosuid / nodev).
# Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
# ============================================================================
set -u
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0"; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
export USBFW_ETC="$T/etc" USBFW_RUN="$T/run" USBFW_LOG="$T/usbfw.log" USBFW_NO_SYSLOG=1
mkdir -p "$USBFW_ETC"; printf 'MOUNT_BASE=%s/mnt\nMOUNT_USER=0\n' "$T" > "$USBFW_ETC/usbfw.conf"
MOUNTER="$ROOT/bin/usbfw-mount"

PASS=0; FAIL=0; LOOPS=()
ok()  { PASS=$((PASS+1)); printf '  \e[32mPASS\e[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \e[31mFAIL\e[0m %s\n' "$1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }
cleanup() {
    local l
    for l in "${LOOPS[@]:-}"; do [[ -n $l ]] && { umount -l "/dev/$l" 2>/dev/null; losetup -d "/dev/$l" 2>/dev/null; }; done
    for m in "$T"/mnt/*; do umount -l "$m" 2>/dev/null; done
    rm -rf "$T"
}
trap cleanup EXIT

mkimg() {   # <fs> <label> -> prints loop name (e.g. loop3)
    local img="$T/$2.img"
    truncate -s 16M "$img"
    case "$1" in
        vfat) mkfs.vfat -n "$2" "$img" >/dev/null ;;
        ext4) mkfs.ext4 -q -L "$2" "$img" ;;
        ext2) mkfs.ext2 -q -L "$2" "$img" ;;
    esac
    local dev; dev="$(losetup -f --show "$img")" || return 1
    LOOPS+=("${dev#/dev/}"); echo "${dev#/dev/}"
}

for fs in vfat ext4; do
    echo "== $fs stick =="
    if ! grep -qw "$fs" /proc/filesystems; then modprobe "$fs" 2>/dev/null; fi
    if ! grep -qw "$fs" /proc/filesystems; then echo "  SKIP  kernel has no $fs driver"; continue; fi
    name="$(mkimg $fs "STICK_${fs^^}")" || { echo "cannot create loop device (container without loop support?)"; exit 2; }
    "$MOUNTER" mount "$name"
    mp="$(cat "$USBFW_RUN/mounts/$name" 2>/dev/null)"
    check "mounted under MOUNT_BASE"              '[[ -n $mp && -d $mp ]]'
    # shellcheck disable=SC2034
    opts="$(findmnt -n -o OPTIONS --mountpoint "$mp")"
    check "kernel reports noexec"                     '[[ ",$opts," == *,noexec,* ]]'
    check "kernel reports nosuid"                     '[[ ",$opts," == *,nosuid,* ]]'
    check "kernel reports nodev"                      '[[ ",$opts," == *,nodev,* ]]'

    # Prove noexec really bites: drop an executable script on the stick and run it
    printf '#!/bin/sh\necho EXECUTED\n' > "$mp/payload.sh"; chmod +x "$mp/payload.sh" 2>/dev/null
    out="$("$mp/payload.sh" 2>&1)"; rc=$?
    check "direct execution of payload.sh is refused (rc=$rc)" '[[ $rc -ne 0 && $out != *EXECUTED* ]]'
    out="$(sh "$mp/payload.sh" 2>&1)"
    echo "     (note: 'sh payload.sh' => '$out'  - noexec stops execve(), not interpreters; see docs/REPORT.md)"

    "$MOUNTER" umount "$name"
    check "umount cleans state + mountpoint"          '[[ ! -e $USBFW_RUN/mounts/$name && ! -d $mp ]]'
done

echo "== filesystem allow-list =="
name="$(mkimg ext2 "EXT2")" # Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
printf 'MOUNT_BASE=%s/mnt\nMOUNT_USER=0\nALLOWED_FS="vfat"\n' "$T" > "$USBFW_ETC/usbfw.conf"
"$MOUNTER" mount "$name"
check "ext2 refused when ALLOWED_FS=vfat"             '[[ ! -e $USBFW_RUN/mounts/$name ]] && grep -q MOUNT-DENIED "$USBFW_LOG"'

echo
if (( FAIL == 0 )); then printf '\e[32mALL %d INTEGRATION TESTS PASSED\e[0m\n' "$PASS"; else printf '\e[31m%d FAILED\e[0m\n' "$FAIL"; exit 1; fi
