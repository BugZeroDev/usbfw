#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034   # globals are consumed by the scripts that source this file
# ============================================================================
#  usbfw-lib.sh  -  shared library for the BadUSB & Peripheral Hardware Firewall
#
#  Sourced by: usbfw-guard (udev hook), usbfw (CLI), usbfw-mount (secure mounter)
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  Everything that touches the kernel goes through SYSFS_ROOT so the whole
#  engine can be tested against a fake /sys tree (see tests/run_tests.sh).
# ============================================================================

USBFW_VERSION="1.0.0"

# ---- overridable roots (tests point these at a fixture tree) ---------------
: "${SYSFS_ROOT:=/sys}"
: "${USBFW_ETC:=/etc/usbfw}"
: "${USBFW_RUN:=/run/usbfw}"
: "${USBFW_LOG:=/var/log/usbfw.log}"

# ---- defaults (overridden by /etc/usbfw/usbfw.conf) ------------------------
MODE="enforce"                 # enforce | audit (audit: allow all, log what would be blocked)
AUTHORIZED_DEFAULT="0"         # 0 = hold every new device; 2 = hold external, trust internal ports
HID_POLICY="block"             # unknown keyboard/mouse/gamepad: block | allow
NET_POLICY="block"             # unknown USB NIC / RNDIS / Bluetooth dongle: block | allow
OTHER_POLICY="allow"           # audio, video, printers, vendor-specific ...: allow | block
ALLOW_HUBS="yes"               # yes | no
TRUST_INTERNAL="yes"           # trust devices on non-removable (internal) ports
NOTIFY="yes"                   # desktop notification on block
MOUNT_BASE="/media/usbfw"
MOUNT_READONLY="no"            # yes = mount every USB filesystem read-only
MOUNT_USER="auto"              # auto | <username> | <uid>  (owner of FAT/exFAT/NTFS files)
ALLOWED_FS="vfat exfat ntfs ntfs3 ext2 ext3 ext4 iso9660 udf"
UI_PORT="8731"                 # local web dashboard (127.0.0.1 only)

_CONF_KEYS=" UI_PORT MODE AUTHORIZED_DEFAULT HID_POLICY NET_POLICY OTHER_POLICY ALLOW_HUBS \
TRUST_INTERNAL NOTIFY MOUNT_BASE MOUNT_READONLY MOUNT_USER ALLOWED_FS "

# ---------------------------------------------------------------------------
#  Configuration: strict KEY=VALUE parser (never `source`s the file)
# ---------------------------------------------------------------------------
load_config() {
    local f="${USBFW_ETC}/usbfw.conf" line key val
    [[ -r $f ]] || return 0
    while IFS= read -r line || [[ -n $line ]]; do
        line="${line%%#*}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z $line ]] && continue
        [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || continue
        key="${BASH_REMATCH[1]}"
        val="${BASH_REMATCH[2]}"
        val="${val#\"}"; val="${val%\"}"
        [[ $_CONF_KEYS == *" $key "* ]] && printf -v "$key" '%s' "$val"
    done < "$f"
    return 0
}

# ---------------------------------------------------------------------------
#  Logging  (file + syslog).  NEVER pass raw device strings here: sanitize first.
# ---------------------------------------------------------------------------
log() {
    local level="$1"; shift
    local ts
    printf -v ts '%(%Y-%m-%d %H:%M:%S)T' -1
    mkdir -p "$(dirname "$USBFW_LOG")" 2>/dev/null
    printf '%s [%s] %s\n' "$ts" "$level" "$*" >> "$USBFW_LOG" 2>/dev/null
    if [[ -z ${USBFW_NO_SYSLOG:-} ]] && command -v logger >/dev/null 2>&1; then
        logger -t usbfw -p auth.notice -- "[$level] $*" 2>/dev/null
    fi
    return 0
}

# ---------------------------------------------------------------------------
#  Untrusted-input hygiene.  Serial/product strings come from the *device*, i.e.
#  from the attacker.  They must never reach a shell, a log line or a file raw.
# ---------------------------------------------------------------------------
sanitize() {                      # keep a conservative charset, cap the length
    local s="${1:-}"
    s="${s//[^A-Za-z0-9._:@+ -]/_}"
    printf '%s' "${s:0:64}"
}
token() {                         # sanitize + no spaces, '-' if empty (whitelist field)
    local s; s="$(sanitize "${1:-}")"; s="${s// /_}"
    printf '%s' "${s:--}"
}
read_attr() {                     # read a sysfs attribute, empty string if missing
    local f="$1" v=""
    [[ -r $f ]] && IFS= read -r v < "$f" 2>/dev/null
    printf '%s' "$v"
}
lower() { printf '%s' "${1,,}"; }

# JSON string escaping (for the --json interface used by the web UI)
json_esc() {
    local s="${1:-}"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
    s="${s//[[:cntrl:]]/ }"
    printf '%s' "$s"
}

# ---------------------------------------------------------------------------
#  USB class helpers
# ---------------------------------------------------------------------------
class_name() {
    case "$1" in
        00) echo "per-interface" ;;  01) echo "audio" ;;     02) echo "cdc-comm" ;;
        03) echo "HID" ;;            05) echo "physical" ;;  06) echo "imaging" ;;
        07) echo "printer" ;;        08) echo "storage" ;;   09) echo "hub" ;;
        0a) echo "cdc-data" ;;       0b) echo "smartcard" ;; 0e) echo "video" ;;
        e0) echo "wireless" ;;       ef) echo "misc" ;;      fe) echo "app-specific" ;;
        ff) echo "vendor" ;;         *)  echo "class-$1" ;;
    esac
}

# "03:01:01" -> "HID-keyboard"   "03:01:02" -> "HID-mouse"   "08:06:50" -> "storage"
iface_label() {
    local cc="${1%%:*}" rest="${1#*:}"
    local sc="${rest%%:*}" pr="${rest#*:}"
    if [[ $cc == 03 && $sc == 01 ]]; then
        case "$pr" in 01) echo "HID-keyboard"; return ;; 02) echo "HID-mouse"; return ;; esac
    fi
    class_name "$cc"
}

# ---------------------------------------------------------------------------
#  Descriptor parser  -  the heart of "inspect before the OS activates it"
#
#  /sys/bus/usb/devices/<busid>/descriptors is a binary blob the kernel read from
#  the device during enumeration: [device descriptor][config][iface][ep]...
#  It exists even while authorized=0 (no driver bound, no interface device
#  nodes yet), so we can judge the device *before* any driver can act on it.
#
#  Sets:  DESC_MALFORMED (0|1)   DESC_DEVCLASS ("00")   DESC_IFACES (array "CC:SS:PP")
# ---------------------------------------------------------------------------
parse_descriptors() {
    local file="$1"
    DESC_MALFORMED=0; DESC_DEVCLASS="00"; DESC_IFACES=()
    if [[ ! -r $file ]]; then DESC_MALFORMED=1; return 1; fi

    local -a b=()
    mapfile -t b < <(od -An -v -tu1 -w1 "$file" | tr -d ' ')
    local n=${#b[@]} i=0 len typ key
    local -A seen=()

    # must start with an 18-byte device descriptor (bDescriptorType == 1)
    if (( n < 18 || n > 65536 || b[0] < 18 || b[1] != 1 )); then
        DESC_MALFORMED=1; return 1
    fi

    while (( i < n )); do
        if (( i + 2 > n )); then DESC_MALFORMED=1; break; fi
        len=${b[i]}; typ=${b[i+1]}
        # bLength < 2 would loop forever; bLength past EOF = truncated/lying device
        if (( len < 2 || i + len > n )); then DESC_MALFORMED=1; break; fi
        case "$typ" in
            1)  printf -v DESC_DEVCLASS '%02x' "${b[i+4]}" ;;            # device descriptor
            4)  if (( len >= 9 )); then                                  # interface descriptor
                    printf -v key '%02x:%02x:%02x' "${b[i+5]}" "${b[i+6]}" "${b[i+7]}"
                    if [[ -z ${seen[$key]:-} ]]; then seen[$key]=1; DESC_IFACES+=("$key"); fi
                else
                    DESC_MALFORMED=1; break
                fi ;;
        esac
        i=$(( i + len ))
    done
    return "$DESC_MALFORMED"
}

# Fingerprint = SHA-256 over the raw descriptor blob.  Pins a whitelist entry to
# the exact interface layout, so a clone that copies VID:PID but adds an extra
# HID interface does NOT inherit the trust.
fingerprint() {
    local f="$1"
    [[ -r $f ]] || { printf 'none'; return; }
    sha256sum < "$f" | cut -d' ' -f1
}

# classify: DESC_* -> HAS_* flags and a human label
classify() {
    HAS_HID=0; HAS_STORAGE=0; HAS_NET=0; HAS_HUB=0; HAS_OTHER=0
    local c k
    local -a classes=("$DESC_DEVCLASS")
    for k in "${DESC_IFACES[@]}"; do classes+=("${k%%:*}"); done
    for c in "${classes[@]}"; do
        case "$c" in
            00)          ;;
            03)          HAS_HID=1 ;;
            08)          HAS_STORAGE=1 ;;
            02|0a|e0)    HAS_NET=1 ;;
            09)          HAS_HUB=1 ;;
            *)           HAS_OTHER=1 ;;
        esac
    done
    CLASS_LABEL=""
    for k in "${DESC_IFACES[@]}"; do CLASS_LABEL+="$(iface_label "$k") "; done
    if [[ -z $CLASS_LABEL ]]; then CLASS_LABEL="$(class_name "$DESC_DEVCLASS") "; fi
    CLASS_LABEL="${CLASS_LABEL% }"
}

# ---------------------------------------------------------------------------
#  Whitelist   (/etc/usbfw/whitelist.conf)
#     VID:PID|SERIAL|FINGERPRINT|comment|date          ('*' = wildcard field)
# ---------------------------------------------------------------------------
wl_file() { printf '%s/whitelist.conf' "$USBFW_ETC"; }

whitelist_match() {               # vid pid serial fingerprint
    local f wvp wser wfp rest
    f="$(wl_file)"; [[ -r $f ]] || return 1
    while IFS='|' read -r wvp wser wfp rest || [[ -n $wvp ]]; do
        [[ -z $wvp || $wvp == \#* ]] && continue
        [[ ${wvp,,} == "${1}:${2}" ]] || continue
        [[ $wser == "*" || $wser == "$3" ]] || continue
        [[ $wfp == "*" || $wfp == "$4" ]] || continue
        return 0
    done < "$f"
    return 1
}

whitelist_add() {                 # vid pid serial fingerprint comment
    local f; f="$(wl_file)"
    mkdir -p "$USBFW_ETC"
    if whitelist_match "$1" "$2" "$3" "$4"; then return 0; fi
    printf '%s:%s|%s|%s|%s|%(%Y-%m-%d)T\n' "$1" "$2" "$3" "$4" "$(sanitize "$5" | tr '|' '_')" -1 >> "$f"
}

# ---------------------------------------------------------------------------
#  Policy engine
#  Input globals : DESC_*, HAS_*, VID, PID, SERIAL_T, FP
#  Output globals: VERDICT (ALLOW|BLOCK) and REASON
# ---------------------------------------------------------------------------
_policy() {                       # allow|block, reason-if-allowed, reason-if-blocked
    if [[ $1 == allow ]]; then VERDICT="ALLOW"; REASON="$2"; else VERDICT="BLOCK"; REASON="$3"; fi
}

decide() {
    VERDICT="BLOCK"; REASON=""

    # 1. Garbage descriptors are an attack in themselves (parser fuzzing, lying devices)
    if (( DESC_MALFORMED )); then
        REASON="malformed or truncated USB descriptors"; return
    fi
    # 2. Explicit administrator trust (pinned to VID:PID + serial + descriptor fingerprint)
    if whitelist_match "$VID" "$PID" "$SERIAL_T" "$FP"; then
        VERDICT="ALLOW"; REASON="whitelisted by administrator"; return
    fi
    # 3. THE BadUSB signature: a "flash drive" that also claims to be a keyboard/mouse
    if (( HAS_HID && HAS_STORAGE )); then
        REASON="BadUSB signature: mass-storage + HID keyboard/mouse in one device"; return
    fi
    # 4. Other classic hybrids: keyboard + network adapter (traffic redirection + typing)
    if (( HAS_HID && HAS_NET )); then
        REASON="suspicious composite: HID + network/wireless adapter"; return
    fi
    # 5. Plain unknown input device
    if (( HAS_HID )); then
        _policy "$HID_POLICY" "HID device allowed by HID_POLICY=allow" "unknown HID input device (not whitelisted)"
        return
    fi
    # 6. Network-like devices
    if (( HAS_NET )); then
        _policy "$NET_POLICY" "network device allowed by NET_POLICY=allow" "unknown USB network/wireless adapter (not whitelisted)"
        return
    fi
    # 7. Pure storage: allowed, but the mounter will force noexec,nosuid,nodev
    if (( HAS_STORAGE )); then
        VERDICT="ALLOW"; REASON="pure mass-storage (will be mounted noexec,nosuid,nodev)"; return
    fi
    # 8. Hubs
    if (( HAS_HUB && ! HAS_OTHER )); then
        if [[ $ALLOW_HUBS == yes ]]; then VERDICT="ALLOW"; REASON="USB hub"
        else REASON="hubs disabled by ALLOW_HUBS=no"; fi
        return
    fi
    # 9. Everything else (audio, video, printers, vendor-specific ...)
    _policy "$OTHER_POLICY" "non-input class allowed by OTHER_POLICY=allow" "class not permitted by OTHER_POLICY=block"
}

# ---------------------------------------------------------------------------
#  inspect_dev <sysfs-dir>  -> fills every global used by decide() and the CLI
# ---------------------------------------------------------------------------
inspect_dev() {
    local dir="$1"
    DEV_DIR="$dir"; BUSID="${dir##*/}"
    VID="$(lower "$(read_attr "$dir/idVendor")")"
    PID="$(lower "$(read_attr "$dir/idProduct")")"
    SERIAL_T="$(token "$(read_attr "$dir/serial")")"
    MANUF="$(sanitize "$(read_attr "$dir/manufacturer")")"
    PRODUCT="$(sanitize "$(read_attr "$dir/product")")"
    AUTH="$(read_attr "$dir/authorized")"
    REMOVABLE="$(read_attr "$dir/removable")"
    FP="$(fingerprint "$dir/descriptors")"
    parse_descriptors "$dir/descriptors"
    classify
    decide
}

is_root_hub()  { [[ $1 == usb* ]]; }
is_interface() { [[ $1 == *:* ]]; }

# ---------------------------------------------------------------------------
#  Enforcement
# ---------------------------------------------------------------------------
set_authorized() {                # dir 0|1
    printf '%s' "$2" > "$1/authorized" 2>/dev/null
}

notify_user() {                   # title body   (best effort, never blocks the decision)
    [[ $NOTIFY == yes ]] || return 0
    [[ -n ${USBFW_TEST:-} ]] && return 0
    command -v notify-send >/dev/null 2>&1 || return 0
    command -v loginctl    >/dev/null 2>&1 || return 0
    local sid uid user
    while read -r sid uid user _; do
        [[ -n $sid && -S /run/user/$uid/bus ]] || continue
        timeout 3 runuser -u "$user" -- env "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus" \
            notify-send -u critical -a usbfw "$1" "$2" 2>/dev/null
    done < <(loginctl list-sessions --no-legend 2>/dev/null)
    return 0
}

write_state() {                   # busid -> /run/usbfw/devices/<busid>
    mkdir -p "$USBFW_RUN/devices" 2>/dev/null || return 0
    printf 'verdict=%s\nreason=%s\nid=%s:%s\nclasses=%s\nts=%(%s)T\n' \
        "$VERDICT" "$REASON" "$VID" "$PID" "$CLASS_LABEL" -1 > "$USBFW_RUN/devices/$BUSID" 2>/dev/null
}

# guard_device <sysfs-dir>   -  inspect, decide, ENFORCE, log.   Used by hook & `usbfw scan`
guard_device() {
    local dir="$1"
    inspect_dev "$dir"
    local id="$VID:$PID" desc
    desc="bus=$BUSID id=$id serial=$SERIAL_T product='$PRODUCT' classes=[$CLASS_LABEL] fp=${FP:0:12}"

    # Internal (soldered/non-removable) ports are trusted when configured
    if [[ $TRUST_INTERNAL == yes && $REMOVABLE == fixed ]]; then
        [[ $AUTH == 1 ]] || set_authorized "$dir" 1
        log INFO "ALLOW  $desc :: internal non-removable device"
        VERDICT="ALLOW"; REASON="internal non-removable device"; write_state
        return 0
    fi

    if [[ $MODE == audit ]]; then # Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
        [[ $AUTH == 1 ]] || set_authorized "$dir" 1
        log AUDIT "would-$VERDICT $desc :: $REASON (audit mode: device authorized)"
        write_state
        return 0
    fi

    if [[ $VERDICT == ALLOW ]]; then
        [[ $AUTH == 1 ]] || set_authorized "$dir" 1
        log INFO "ALLOW  $desc :: $REASON"
    else
        # deauthorize also covers devices that slipped in before lockdown was active
        [[ $AUTH == 0 ]] || set_authorized "$dir" 0
        log ALERT "BLOCK  $desc :: $REASON"
        write_state
        notify_user "USB device blocked" "$PRODUCT ($id): $REASON. Review with: sudo usbfw list"
        return 0
    fi
    write_state
    return 0
}

# ---------------------------------------------------------------------------
#  Hardened mount options (used by usbfw-mount)
# ---------------------------------------------------------------------------
fs_allowed() {                    # fstype  -> 0 if in ALLOWED_FS
    local fs="$1" a
    for a in $ALLOWED_FS; do [[ $a == "$fs" ]] && return 0; done
    return 1
}

# build_mount_opts <fstype> <uid> <gid>   -> prints option string
build_mount_opts() {
    local fs="$1" uid="${2:-0}" gid="${3:-0}"
    local o="nosuid,nodev,noexec,noatime"
    [[ $MOUNT_READONLY == yes ]] && o+=",ro"
    case "$fs" in
        vfat)           o+=",uid=$uid,gid=$gid,fmask=0177,dmask=0077,iocharset=utf8" ;;
        exfat|ntfs3|ntfs|ntfs-3g)
                        o+=",uid=$uid,gid=$gid,fmask=0177,dmask=0077" ;;
        iso9660|udf)    o+=",ro,uid=$uid,gid=$gid" ;;
    esac
    printf '%s' "$o"
}

# resolve_mount_user -> sets M_UID, M_GID
resolve_mount_user() {
    M_UID=0; M_GID=0
    local u="$MOUNT_USER" uid
    if [[ $u == auto ]]; then
        uid="$(loginctl list-sessions --no-legend 2>/dev/null | awk '$2>=1000{print $2; exit}')"
    elif [[ $u =~ ^[0-9]+$ ]]; then
        uid="$u"
    else
        uid="$(id -u -- "$u" 2>/dev/null)"
    fi
    if [[ -n ${uid:-} ]]; then
        M_UID="$uid"
        M_GID="$(id -g -- "$uid" 2>/dev/null || echo "$uid")"
    fi
}
