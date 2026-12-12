#!/usr/bin/env bash
# ============================================================================
# shellcheck disable=SC2034,SC2016   # vars are consumed through eval in check()
#  tests/run_tests.sh
#  Builds a fake /sys/bus/usb tree containing REAL binary USB descriptors
# Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  (hand-assembled hex), then runs the actual usbfw-guard / usbfw / library
#  against it.  No root, no hardware, no kernel modules required.
#
#      ./tests/run_tests.sh
# ============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT

# shellcheck source=tests/fixtures.sh
. "$ROOT/tests/fixtures.sh"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \e[32mPASS\e[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \e[31mFAIL\e[0m %s\n' "$1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1   [$2]"; fi; }

echo "== 1. descriptor parser =="
. "$ROOT/lib/usbfw-lib.sh"
hex2bin "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" "$T/d1.bin"
parse_descriptors "$T/d1.bin"; classify
check "pen drive: 1 interface 08:06:50"          '[[ ${#DESC_IFACES[@]} == 1 && ${DESC_IFACES[0]} == 08:06:50 ]]'
check "pen drive: flags storage only"            '(( HAS_STORAGE && !HAS_HID && !HAS_NET ))'
hex2bin "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "$T/d2.bin"
parse_descriptors "$T/d2.bin"; classify
check "composite: both interfaces found"         '[[ ${#DESC_IFACES[@]} == 2 && $CLASS_LABEL == "storage HID-keyboard" ]]'
check "composite: HID+STORAGE flags"             '(( HAS_HID && HAS_STORAGE ))'
hex2bin "$(devdesc 1234 abcd) 09 02 20 00 01 01 00 80 32 09 04 00 00 02 08" "$T/d3.bin"
parse_descriptors "$T/d3.bin"
check "truncated descriptor -> malformed"        '(( DESC_MALFORMED ))'
hex2bin "$(devdesc 1234 abcd) 00 02 20" "$T/d4.bin"
parse_descriptors "$T/d4.bin"
check "bLength=0 (infinite-loop bait) -> malformed, terminates" '(( DESC_MALFORMED ))'
hex2bin "12 01 00" "$T/d5.bin"; parse_descriptors "$T/d5.bin"
check "too-short blob -> malformed"              '(( DESC_MALFORMED ))'

echo "== 2. guard: policy decisions =="
reset_conf
mkdev 1-1 0781 5567 "4C530001" removable "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" SanDisk "Cruzer Blade"
runguard 1-1
check "clean pen drive is authorized"            '[[ $(auth 1-1) == 1 ]]'
check "log says ALLOW"                           'grep -q "ALLOW .*1-1" "$USBFW_LOG"'

mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "Totally" "Flash Drive"
runguard 1-2
check "BadUSB (storage+keyboard) stays unauthorized" '[[ $(auth 1-2) == 0 ]]'
check "log says BadUSB signature"                'grep -q "BLOCK .*BadUSB signature" "$USBFW_LOG"'
check "log marked ALERT"                         'grep -q "\[ALERT\] BLOCK .*1-2" "$USBFW_LOG"'

mkdev 1-3 046d c31c "KBD123" removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
runguard 1-3
check "unknown plain keyboard blocked (HID_POLICY=block)" '[[ $(auth 1-3) == 0 ]]'

mkdev 1-4 0bda 8153 "NIC1" removable "$(devdesc 0bda 8153) $(cfg 2 "$CDC_ECM_IF")" Realtek "USB NIC"
runguard 1-4
check "unknown USB network adapter blocked"      '[[ $(auth 1-4) == 0 ]]'

mkdev 1-5 05e3 0608 "" removable "$(devdesc_hub 05e3 0608) $(cfg 1 "$HUB_IF")" Genesys "USB Hub"
runguard 1-5
check "hub allowed"                              '[[ $(auth 1-5) == 1 ]]'

mkdev 1-6 046d 0825 "CAM" removable "$(devdesc 046d 0825) $(cfg 1 "$AUDIO_IF")" Logitech "Webcam mic"
runguard 1-6
check "non-input class (audio) allowed by default" '[[ $(auth 1-6) == 1 ]]'

mkdev 1-7 dead beef "MAL" removable "$(devdesc dead beef) 09 02 20 00 01 01 00 80 32 09 04 00 00 02 08" "x" "y"
runguard 1-7
check "malformed descriptors blocked"            '[[ $(auth 1-7) == 0 ]]'
check "log says malformed"                       'grep -q "malformed" "$USBFW_LOG"'

mkdev 1-8 1234 beef "MOUSEKB" removable "$(devdesc 1234 beef) $(cfg 2 "$KEYBOARD_IF $CDC_ECM_IF")" "x" "kbd+nic"
runguard 1-8
check "HID + network composite blocked"          '[[ $(auth 1-8) == 0 ]]'

echo "== 3. whitelist, pinned to descriptor fingerprint =="
reset_conf
mkdev 1-3 046d c31c "KBD123" removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
runguard 1-3
check "keyboard blocked before whitelisting"     '[[ $(auth 1-3) == 0 ]]'
"$CLI" whitelist add 1-3 >/dev/null
check "whitelist file written with fingerprint"  'grep -Eq "^046d:c31c\|KBD123\|[0-9a-f]{64}\|" "$USBFW_ETC/whitelist.conf"'
set_authorized "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/1-3" 0
runguard 1-3
check "whitelisted keyboard is authorized"       '[[ $(auth 1-3) == 1 ]]'
# attacker clones VID:PID+serial but adds a storage interface
mkdev 1-9 046d c31c "KBD123" removable "$(devdesc 046d c31c) $(cfg 2 "$KEYBOARD_IF $STORAGE_IF")" Logitech "USB Keyboard"
runguard 1-9
check "clone with same VID:PID but different descriptors is NOT trusted" '[[ $(auth 1-9) == 0 ]]'
"$CLI" whitelist remove 1 >/dev/null
set_authorized "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/1-3" 0
runguard 1-3
check "after 'whitelist remove' keyboard blocked again" '[[ $(auth 1-3) == 0 ]]'

echo "== 4. modes & config =="
reset_conf
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "Totally" "Flash Drive"
printf 'MODE=audit\n' > "$USBFW_ETC/usbfw.conf"
runguard 1-2
check "audit mode: device authorized"            '[[ $(auth 1-2) == 1 ]]'
check "audit mode: would-BLOCK logged"           'grep -q "\[AUDIT\] would-BLOCK" "$USBFW_LOG"'
printf 'HID_POLICY=allow\n' > "$USBFW_ETC/usbfw.conf"
mkdev 1-3 046d c31c "KBD123" removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
runguard 1-3 # Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
check "HID_POLICY=allow lets plain keyboard in"  '[[ $(auth 1-3) == 1 ]]'
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "Totally" "Flash Drive"
runguard 1-2
check "...but storage+HID is still blocked"      '[[ $(auth 1-2) == 0 ]]'
printf 'TRUST_INTERNAL=yes\n' > "$USBFW_ETC/usbfw.conf"
mkdev 1-10 8087 0a2b "" fixed "$(devdesc 8087 0a2b) $(cfg 1 "$KEYBOARD_IF")" Intel "Internal HID"
runguard 1-10
check "internal (removable=fixed) device trusted" '[[ $(auth 1-10) == 1 ]]'
reset_conf
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "Totally" "Flash Drive"
printf '1\n' > "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/1-2/authorized"
runguard 1-2
check "already-authorized BadUSB gets DEAUTHORIZED" '[[ $(auth 1-2) == 0 ]]'

echo "== 5. hostile strings from the device =="
reset_conf
mkdev 1-11 0781 5567 'X"; touch '"$T"'/PWNED; echo "' removable "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" \
    '$(touch '"$T"'/PWNED2)' $'Evil\n2099-01-01 00:00:00 [INFO] ALLOW forged line'
runguard 1-11
check "shell metacharacters in serial/product never executed" '[[ ! -e $T/PWNED && ! -e $T/PWNED2 ]]'
check "newline injection cannot forge a log line" '[[ $(wc -l < "$USBFW_LOG") == 1 ]]'
check "serial token is sanitized in log"         '! grep -q "[\"\$;]" "$USBFW_LOG"'

echo "== 6. guard input validation =="
reset_conf
"$GUARD" add "/devices/../../etc/passwd"; check "path traversal ignored" '[[ ! -s $USBFW_LOG ]]'
"$GUARD" add "/devices/pci0000:00/0000:00:14.0/usb1/1-1:1.0"; check "interface nodes ignored" '[[ ! -s $USBFW_LOG ]]'
"$GUARD" add "/devices/pci0000:00/0000:00:14.0/usb1"; check "root hub ignored" '[[ ! -s $USBFW_LOG ]]'

echo "== 7. CLI =="
reset_conf # Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" "Totally" "Flash Drive"
mkdev 1-3 046d c31c "KBD123" removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
runguard 1-2; runguard 1-3
out="$("$CLI" list)"
check "usbfw list shows BLOCK + BadUSB reason"   '[[ $out == *BLOCK* && $out == *"BadUSB signature"* ]]'
"$CLI" allow 1-2 >/dev/null 2>&1; rc=$?
check "usbfw allow refuses storage+HID without -y" '[[ $rc != 0 && $(auth 1-2) == 0 ]]'
"$CLI" allow 1-2 -y >/dev/null 2>&1
check "usbfw allow -y authorizes it"             '[[ $(auth 1-2) == 1 ]]'
"$CLI" allow 1-3 -p >/dev/null 2>&1
check "usbfw allow -p authorizes + whitelists"   '[[ $(auth 1-3) == 1 ]] && grep -q "^046d:c31c|" "$USBFW_ETC/whitelist.conf"'
"$CLI" block 1-3 >/dev/null
check "usbfw block deauthorizes"                 '[[ $(auth 1-3) == 0 ]]'
mkdir -p "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1"
echo 1 > "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/authorized_default"
ln -sfn "$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1" "$SYSFS_ROOT/bus/usb/devices/usb1"
"$CLI" lockdown on >/dev/null
check "lockdown on writes authorized_default=0"  '[[ $(<"$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/authorized_default") == 0 ]]'
check "status reports lockdown ACTIVE"           '"$CLI" status | grep -q "ACTIVE"'
"$CLI" lockdown off >/dev/null
check "lockdown off restores authorized_default=1" '[[ $(<"$SYSFS_ROOT/devices/pci0000:00/0000:00:14.0/usb1/authorized_default") == 1 ]]'
check "usbfw rejects malformed busid"            '! "$CLI" allow "1-2; rm -rf /" >/dev/null 2>&1'

echo "== 8. mount hardening options =="
reset_conf
load_config 
check "vfat: nosuid,nodev,noexec present"        'o=$(build_mount_opts vfat 1000 1000); [[ $o == *nosuid* && $o == *nodev* && $o == *noexec* ]]'
check "vfat: exec bits stripped (fmask=0177)"    'build_mount_opts vfat 1000 1000 | grep -q "fmask=0177"'
check "ext4: nosuid,nodev,noexec present"        'o=$(build_mount_opts ext4); [[ $o == *nosuid* && $o == *nodev* && $o == *noexec* ]]'
MOUNT_READONLY=yes
check "MOUNT_READONLY=yes adds ro"               'build_mount_opts exfat 1 1 | grep -qw ro'
MOUNT_READONLY=no
check "vfat/ext4 allowed filesystems"            'fs_allowed vfat && fs_allowed ext4'
check "unlisted fs (reiserfs, hfsplus) refused"  '! fs_allowed reiserfs && ! fs_allowed hfsplus && ! fs_allowed ""'
check "usbfw-mount opts prints hardened string"  '"$ROOT/bin/usbfw-mount" opts vfat | grep -q "noexec"'

echo
if (( FAIL == 0 )); then printf '\e[32mALL %d TESTS PASSED\e[0m\n' "$PASS"; else printf '\e[31m%d FAILED\e[0m, %d passed\n' "$FAIL" "$PASS"; exit 1; fi
