Copyright and License

Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.

This repository is publicly available for viewing and code review.

No license is granted to copy, modify, redistribute, sublicense,
or commercially use this code without prior written permission
from the copyright owner, except for rights provided under
GitHub's Terms of Service or applicable law.

All rights not expressly granted are reserved.

For permission to use this code, please contact the copyright owner.



# usbfw — BadUSB & Peripheral Hardware Firewall (Linux, Bash)

A kernel-event USB guard for Linux. Every new USB device is **held by the kernel in an unauthorized state**, its raw
**descriptors are inspected**, and only then is it activated (or refused). Storage devices are mounted automatically
with `noexec,nosuid,nodev`.

> Operating Systems course project — I/O subsystem, device drivers, kernel hotplug events (uevent/udev), VFS mount flags.

| Threat | What usbfw does |
|---|---|
| "Flash drive" that also registers as a keyboard (BadUSB / Rubber-Ducky style) | Blocked before any HID driver binds. Keystrokes are never delivered. |
| Unknown keyboard/mouse, USB NIC, Bluetooth dongle | Blocked unless whitelisted (policy-configurable). |
| Clone of a trusted device (same VID:PID/serial, extra interface) | Rejected: whitelist is pinned to a SHA-256 of the full descriptor set. |
| Malformed / lying descriptors | Blocked. |
| Malware on a normal flash drive | Mounted `noexec,nosuid,nodev`, exec bits stripped, only allow-listed filesystems. |

The firewall engine is pure Bash (+ a udev rule and systemd units). The optional **web dashboard** adds a ~250-line
Python backend (standard library only) and a dependency-free HTML/CSS/JS front end, so people can interact with it
without touching a terminal, Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.

---

## 0. Quick start in VS Code (no root, no USB hardware needed)

Requires Linux (or **WSL2 Ubuntu** on Windows). macOS can only show the demo page.

```bash
sudo apt update && sudo apt install -y unzip python3 curl shellcheck
unzip usbfw.zip && cd usbfw && code .          # opens VS Code; accept the recommended extensions
chmod +x bin/* tests/*.sh tools/*.sh install.sh ui/usbfw-ui.py
./tests/run_tests.sh                           # 52 engine tests
./tools/dev-sandbox.sh start                   # real engine + dashboard on FAKE USB devices
#   -> open the printed http://127.0.0.1:8731/#token=... URL in your browser
./tools/dev-sandbox.sh plug-badusb             # (2nd terminal) watch the dashboard raise an alert
```

All of these are also available in VS Code via **Terminal → Run Task… → "usbfw: …"** (`.vscode/tasks.json`).
Installing on a real machine (`sudo ./install.sh`) is described in §3.

---

## 1. How it works

```
 plug in device
      │
      ▼
 xHCI/EHCI host controller ── enumeration ──► usbcore reads device + config descriptors
      │                                          authorized_default=0  ⇒  device stays UNAUTHORIZED
      │                                          (no configuration set, no interface, NO DRIVER BOUND)
      ▼
 kernel emits uevent (netlink)  ACTION=add SUBSYSTEM=usb DEVTYPE=usb_device
      │
      ▼
 systemd-udevd ── rule 85-usbfw.rules ──► /usr/local/sbin/usbfw-guard add $DEVPATH
                                               │ 1. read /sys/.../descriptors  (binary, available while unauthorized)
                                               │ 2. parse interface descriptors  (class:subclass:protocol)
                                               │ 3. policy engine  (whitelist → BadUSB signature → class policy)
                                               ▼
                         ALLOW: echo 1 > /sys/.../authorized     BLOCK: leave 0 (+ log + notification)
                                               │
      ┌────────────────────────────────────────┘
      ▼   (only allowed storage reaches this point)
 kernel creates /dev/sdX1 ─► udev rule ─► systemd-run usbfw-mount
                                               │ filesystem allow-list (blkid)
                                               │ mount -o nosuid,nodev,noexec,...  (+fmask strips exec bits)
                                               │ read options back from the kernel; unmount if any flag is missing
                                               ▼
                                         /media/usbfw/<label>
```

**Key trick:** the Linux USB core can enumerate a device *without activating it*. With
`/sys/bus/usb/devices/usbN/authorized_default = 0`, a new device has its descriptors read but the kernel never calls
`usb_set_configuration()`, so no interface exists and no class driver (`usbhid`, `usb-storage`, `cdc_ether`, …) can attach.
Writing `1` to the device's `authorized` file configures it and lets drivers bind. This is the same mechanism USBGuard uses;
usbfw implements the policy layer in Bash so every step is visible and explainable.

### Decision order (`decide()` in `lib/usbfw-lib.sh`)

1. Malformed/truncated descriptors → **BLOCK**
2. Whitelist match (VID:PID + serial + descriptor fingerprint) → **ALLOW**
3. Storage **and** HID in one device → **BLOCK** *(the BadUSB signature)*
4. HID **and** network/wireless in one device → **BLOCK**
5. HID only → `HID_POLICY` (default **block**)
6. Network/wireless only → `NET_POLICY` (default **block**)
7. Storage only → **ALLOW** (mounted hardened)
8. Hub → `ALLOW_HUBS`
9. Other classes (audio, video, printer, vendor…) → `OTHER_POLICY`

---

## 2. Project layout

```
usbfw/
├── bin/
│   ├── usbfw              CLI (status, list, allow, block, whitelist, lockdown, scan, log, panic ...)
│   ├── usbfw-guard        udev hook: runs on every USB add/remove event
│   └── usbfw-mount        hardened mounter (called via systemd-run)
├── lib/usbfw-lib.sh       config parser, descriptor parser, classifier, whitelist, policy engine, enforcement
├── etc/usbfw.conf         settings           etc/whitelist.conf   trusted devices
├── udev/85-usbfw.rules    kernel-event wiring
├── systemd/usbfw-lockdown.service   enables lockdown early at boot + re-scans attached devices
├── ui/
│   ├── usbfw-ui.py        web dashboard backend (Python stdlib): auth, validation, calls the CLI
│   └── index.html  app.js  style.css      front end (no frameworks, no external resources)
├── systemd/usbfw-ui.service         runs the dashboard on 127.0.0.1 only
├── tools/fake-badusb-gadget.sh      demo: presents "Flash Drive + Keyboard" (no keystrokes are ever sent)
├── tools/dev-sandbox.sh             real engine + dashboard on fake USB devices (no root/hardware)
├── .vscode/                         tasks, recommended extensions, settings
├── tools/build-demo.sh              bundles the dashboard into one standalone demo HTML (mock data)
├── tests/run_tests.sh               52 tests on a fake /sys with hand-built descriptors (no root needed)
├── tests/test_ui.sh                 54 tests: HTTP API, authentication, CSRF/DNS-rebinding, injection attempts
├── tests/test_ui_dom.sh             42 front-end tests (jsdom): demo mode + live backend end-to-end
├── tests/mount_integration.sh       real loop-device mounts, checks flags enforced by the kernel (root)
├── docs/REPORT.md         project report: design, OS concepts, evaluation, limitations
└── install.sh
```

---

## 3. Install

Requirements: Linux with systemd + udev, `bash ≥ 4.4`, util-linux (`mount`, `findmnt`, `blkid`, `flock`), coreutils.

```bash
sudo ./install.sh              # first run: AUDIT mode (authorizes all, logs what WOULD be blocked)
sudo usbfw ui                  # prints the dashboard URL (with access token) and opens your browser
sudo usbfw list                # review verdicts (or use the dashboard)
sudo sed -i 's/^MODE=.*/MODE=enforce/' /etc/usbfw/usbfw.conf
sudo usbfw scan                # apply policy now
```

Or `sudo ./install.sh --enforce` to enforce right away; `--no-ui` skips the dashboard (then python3 is not needed). The installer whitelists everything currently plugged in that
the policy would block, so your own USB keyboard keeps working. Remove with `sudo ./install.sh --uninstall [--purge]`.

> **Lock-out safety net:** if you ever lose input, use a PS/2/internal keyboard, SSH, or a TTY from another device and run
> `sudo usbfw panic`. In a VM, test with audit mode first.

Optional boot hardening: add `usbcore.authorized_default=2` (or `0`) to the kernel command line so *even devices present
during early boot* start unauthorized. Mode `2` trusts internal (non-removable) ports, useful on laptops.

---

## 4. Usage

```
usbfw status                   lockdown state, mode, whitelist size, device counts
usbfw list                     all devices with class summary, verdict, reason
usbfw allow 1-2                authorize a blocked device once (until unplugged)
usbfw allow 1-2 -p             authorize + add to whitelist
usbfw allow 1-2 -y             required for storage+HID composites (explicit override)
usbfw block 1-2                deauthorize right now (drivers unbind)
usbfw whitelist list|add <busid>|current|remove <n>
usbfw lockdown on|off          write authorized_default on every host controller
usbfw scan                     re-apply policy to everything attached
usbfw mounts / eject sdb1      show / unmount firewall-mounted sticks
usbfw log [-f] [N]             coloured log
usbfw panic                    emergency exit: lockdown off + authorize everything
```

Real output from the test fixtures (`usbfw list`):

```
BUSID     ID        AUTH   CLASSES                    VERDICT PRODUCT / REASON
1-1       0781:5567 yes    storage                    ALLOW  Cruzer Blade
                                                             -> pure mass-storage (will be mounted noexec,nosuid,nodev)
1-2       1234:abcd no     storage HID-keyboard       BLOCK  Flash_Drive
                                                             -> BadUSB signature: mass-storage + HID keyboard/mouse in one device
1-3       046d:c31c no     HID-keyboard               BLOCK  USB_Keyboard
                                                             -> unknown HID input device (not whitelisted)
1-4       0bda:8153 no     cdc-comm cdc-data          BLOCK  USB_NIC
                                                             -> unknown USB network/wireless adapter (not whitelisted)
```

Log lines (`/var/log/usbfw.log` and syslog tag `usbfw`):

```
[ALERT] BLOCK  bus=1-2 id=1234:abcd serial=EVIL0001 product='Flash_Drive' classes=[storage HID-keyboard] fp=4f289a523ccb :: BadUSB signature: ...
```

---

## 4a. Web dashboard

```bash
sudo usbfw ui        # prints  http://127.0.0.1:8731/#token=...  and tries to open it
```

| Tab | What you can do |
|---|---|
| **Devices** | Live view (refreshes every 2 s) of every attached device: class chips (HID / storage / network), verdict and reason, descriptor fingerprint. Buttons: *Allow once*, *Allow & trust*, *Block now*, *Trust (whitelist)*, *Re-scan*. |
| **Whitelist** | See and remove entries; *Trust all attached devices that policy would block*. |
| **Storage** | Mounted sticks with their `noexec / nosuid / nodev` flags and an *Eject* button. |
| **Event log** | Live, colour-coded log with ALERT / INFO / AUDIT filters. |
| **Settings** | Mode (enforce/audit), HID / network / other policies, hubs, internal-port trust, read-only mounts, kernel lockdown on/off, browser notifications, and a **Panic** button. |

When a new device is blocked a red toast appears (and a browser notification if enabled and the tab is in the background).
A device that looks like BadUSB (storage + HID) can only be overridden by **typing `ALLOW`** in a confirmation dialog.

**Try it without root or hardware:** `./tools/build-demo.sh` creates `usbfw-dashboard-demo.html` (or open
`ui/index.html#demo`). It runs on mock data and has a *Simulate BadUSB plug-in* button, so you can demo the alert flow
in a presentation or take screenshots for the report.

### Security model of the dashboard

The dashboard runs as root (it writes `/sys/.../authorized`), so it is built defensively:

* Listens on **127.0.0.1 only**; the server refuses any other bind address. The systemd unit also sets `IPAddressDeny=any` + `IPAddressAllow=localhost`.
* **Bearer token** (192-bit random, `/etc/usbfw/ui.token`, mode 0600), compared in constant time. The token travels in the URL *fragment* (never sent to the server, never logged) and is removed from the address bar after load. It is **not** accepted in query strings.
* **DNS-rebinding / CSRF:** the `Host` header must be loopback:port, `Origin` (if present) must match, POST bodies must be `application/json`, ≤ 4 KiB.
* **No shell:** the backend runs `usbfw` with an argv list. Every argument is checked against a strict regex or allow-list (bus IDs, device names, config keys *and* values) and the CLI validates again, Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
* **XSS:** device names are attacker-controlled. The server sanitizes them, the front end only uses `textContent` (never `innerHTML`; a test greps for it), and a strict CSP forbids inline script and external resources.

### HTTP API (for scripting)

All calls need `Authorization: Bearer <token>`.

| | |
|---|---|
| `GET /api/state` | `{status, devices[], whitelist[], mounts[], config}` (same as `usbfw state --json`) |
| `GET /api/log?n=200` | parsed log lines |
| `POST /api/allow` | `{"busid":"1-2","permanent":false,"force":false}` |
| `POST /api/block` · `/api/whitelist/add` | `{"busid":"1-2"}` |
| `POST /api/whitelist/remove` | `{"n":1}` |
| `POST /api/whitelist/current` · `/api/scan` · `/api/panic` | `{}` |
| `POST /api/lockdown` | `{"state":"on"}` or `"off"` |
| `POST /api/config` | `{"key":"MODE","value":"audit"}` |
| `POST /api/eject` | `{"dev":"sdb1"}` |

The same data is available on the command line: `usbfw state --json`, `usbfw list --json`, `usbfw config show|set`.

---

## 5. Testing

### 5.1 Automated (no root, no hardware)

```bash
./tests/run_tests.sh                 # 52 checks: engine + policy on a fake /sys with binary descriptors
./tests/test_ui.sh                   # 54 checks: web backend API, auth, CSRF, injection (needs curl, python3)
(cd tests && npm install jsdom) && ./tests/test_ui_dom.sh   # 42 front-end checks (needs node)
sudo ./tests/mount_integration.sh    # real kernel mounts on loop devices
```

`run_tests.sh` covers: descriptor parsing (incl. truncated, `bLength=0`, too short), every policy branch, whitelist pinning,
clone-with-extra-interface rejection, audit mode, deauthorization of already-authorized devices, internal-port trust,
shell-metacharacter / log-injection strings in device serials, `DEVPATH` validation, CLI commands, lockdown, mount options.

`mount_integration.sh` mounts real filesystem images and asserts the *kernel's* mount table shows `noexec,nosuid,nodev`
and that `./payload.sh` on the stick fails with exit 126 (`Permission denied`). Unsupported filesystems are skipped
(e.g. kernels without `vfat`).

### 5.2 Live demo — BadUSB simulation

Option A — second machine (Raspberry Pi Zero/4 in USB-gadget mode) connected to the protected PC:
```bash
# on the Pi
sudo ./tools/fake-badusb-gadget.sh up
# on the protected PC
sudo usbfw log -f
```
Option B — single machine with `dummy_hcd` + `libcomposite` kernel modules:
```bash
sudo ./tools/fake-badusb-gadget.sh up --loopback
sudo usbfw list
dmesg | tail          # "usb X-Y: Device is not authorized for usage"
grep -i "usbfw demo" /proc/bus/input/devices || echo "no keyboard node was created"
sudo ./tools/fake-badusb-gadget.sh down
```

Then: (1) plug an ordinary flash drive → it is mounted at `/media/usbfw/<label>`; `findmnt` shows `noexec,nosuid,nodev`;
(2) run the gadget → blocked, alert logged; (3) `sudo usbfw allow <busid> -y` → shows the override path and the keyboard
node now appears in `/proc/bus/input/devices`.

---

## 6. Limitations (be upfront about these in your presentation)

* **VID:PID/serial are spoofable.** The descriptor-hash pin helps against partial clones, but a device that clones a
  whitelisted device *byte for byte* is indistinguishable at this layer.
* **`noexec` stops `execve()`, not interpreters.** `sh payload.sh`, `python x.py`, or `ld.so ./elf` still run. Mitigation here
  is defence in depth (nosuid/nodev, fmask, read-only option, FS allow-list), not a complete sandbox.
* **Devices that enumerate honestly as one thing and later re-enumerate as another** produce a *new* add event and are judged
  again, but a device that is a legitimate keyboard from the start is a keyboard — behavioural detection (typing speed,
  `evdev` timing) is out of scope (see future work), Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
* **Boot window:** devices present before `usbfw-lockdown.service` runs are caught by `usbfw scan`, but for a zero-gap use
  the `usbcore.authorized_default` kernel parameter.
* **Not covered:** DMA attacks (Thunderbolt/PCIe → use IOMMU), malicious *firmware* of a whitelisted device, Bluetooth/Wi-Fi.
* The dashboard has been tested in jsdom and over HTTP against the fake sysfs; it has **not** been checked in real browsers
  across versions, and it is a local single-operator tool (one shared token, no user accounts, no TLS because it never leaves loopback).
* Only the Linux `authorized` mechanism is implemented (no Windows `WM_DEVICECHANGE`).
* This build was validated on a fake sysfs tree, loop-device mounts, and `udevadm verify` for the rules. Test on real
  hardware (or the gadget) before relying on it, and always keep audit mode / `usbfw panic` in mind.
