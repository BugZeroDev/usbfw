# BadUSB & Peripheral Hardware Firewall — Project Report

**Course:** Operating Systems  **Platform:** Linux  **Implementation:** Bash (engine) + udev rules + systemd units; Python 3 (stdlib) and vanilla JavaScript for the web dashboard

---

## 1. Problem statement

USB was designed on the assumption that a device is what it says it is. The host reads a **descriptor** from the device
and loads a driver for each **interface class** the device declares. A malicious device can therefore declare a *Human
Interface Device* (keyboard) interface, even while also looking like a flash drive. The OS then trusts it as input and
accepts keystrokes at machine speed — a **BadUSB** attack. Antivirus does not see it, because no file is ever read from disk.

**Goal:** a guard that sits between *device enumeration* and *driver activation*, decides from the descriptors whether the
device may be used, and hardens the one class we do want to allow automatically (storage).

## 2. Operating-system concepts used

| Concept | Where it appears in the project |
|---|---|
| **I/O subsystem layering** | Host controller (xHCI) → `usbcore` → class drivers (`usbhid`, `usb-storage`, `cdc_ether`) → input / block subsystems. usbfw intervenes in the `usbcore` layer *before* class drivers bind. |
| **Device drivers & driver binding** | A driver `probe()`s an *interface* that matches its class. Unauthorized devices never get a configuration, so there are no interfaces and no `probe()` calls. |
| **Device enumeration & descriptors** | Device → Configuration → Interface → Endpoint descriptor hierarchy; parsed in `parse_descriptors()` by walking `bLength`/`bDescriptorType` (class `03` = HID, `08` = mass storage, …). |
| **Kernel → user-space events (hotplug)** | The kernel emits a *uevent* (netlink) for each device; `systemd-udevd` matches rules and runs `usbfw-guard`. |
| **sysfs as a kernel interface** | `authorized_default`, `authorized`, `descriptors`, `removable` are the control and observation points; writing `1` to `authorized` is a *system call in disguise* (`write()` → kernel `usb_authorize_device()`). |
| **Virtual File System & mount flags** | `MS_NOEXEC`, `MS_NOSUID`, `MS_NODEV` are per-mount flags checked by `execve()` (`path_noexec`), the setuid logic, and device-node opens. |
| **Mount namespaces** | `systemd-udevd` runs in a private (slave) mount namespace, so mounts must be started with `systemd-run` to be visible to the desktop. |
| **Privilege & trust boundaries** | The device is the attacker; every string it provides (serial, product) is untrusted input and is sanitized before logging/storing. |
| **Race conditions / fail-closed design** | Default state is *unauthorized*. If the hook crashes, the device stays blocked rather than slipping through. |
| **Process synchronisation** | `flock` serialises concurrent mount events (disk + partitions fire in parallel). |

## 3. Design

### 3.1 Architecture

```
kernel (usbcore)        user space
──────────────────      ────────────────────────────────────────────────────────────
authorized_default=0 ─► udev rule ─► usbfw-guard ─► usbfw-lib (parse → classify → decide) ─► sysfs authorized
                                                              │
block device appears ─► udev rule ─► systemd-run ─► usbfw-mount ─► mount -o nosuid,nodev,noexec ─► verify ─► /media/usbfw
```

### 3.2 Why "authorize" instead of "unbind after the fact"?

Unbinding a driver after it attached is a race: the HID driver can already have delivered reports. With
`authorized_default=0` the device is *never configured* until the guard says so, so there is no window.

### 3.3 Policy

Ordered rules (first match wins): malformed → BLOCK; whitelist → ALLOW; storage+HID → BLOCK; HID+network → BLOCK;
HID → `HID_POLICY`; network → `NET_POLICY`; storage → ALLOW (hardened mount); hub → `ALLOW_HUBS`; other → `OTHER_POLICY`.

The whitelist key is `VID:PID | serial | SHA-256(descriptor blob)`. Because the hash covers every interface and endpoint,
a clone that copies VID:PID and serial but adds an extra interface does not match.

### 3.4 Storage hardening

1. **Filesystem allow-list** (`ALLOWED_FS`): each filesystem driver parses attacker-controlled metadata in kernel mode, so unusual ones are refused.
2. **Flags:** `nosuid,nodev,noexec,noatime`; optional `ro`.
3. **FAT/exFAT/NTFS:** `fmask=0177,dmask=0077` — files get no execute bit and are only accessible by the owning user.
4. **Verification:** after `mount`, the live option string is read from the kernel (`findmnt`). If any of the three flags is missing the volume is unmounted.
5. **Desktop automounters disabled** for USB filesystems (`UDISKS_IGNORE=1`) so nothing else mounts the stick without these flags.

### 3.5 Defensive coding of the guard itself

* Never `eval`/`source` untrusted data; the config file is parsed key-by-key against an allow-list of names.
* `DEVPATH` validated by regex, `..` rejected; bus IDs validated before use in the CLI.
* Device strings reduced to `[A-Za-z0-9._:@+ -]`, max 64 chars; only the first line of a sysfs attribute is read (log-injection resistant).
* Descriptor walker rejects `bLength < 2` (non-terminating loop), overruns, and oversized blobs.

### 3.6 User interface

The engine is a command-line tool, so a local web dashboard was added as a thin layer on top. Design rule: **the UI contains no
security logic** - `usbfw-ui.py` only authenticates, validates and forwards to the same `usbfw` CLI an administrator would use,
so the UI and CLI can never disagree. The CLI gained a machine-readable `--json` interface (`usbfw state --json`) as the contract between the two.

Because it is a root process reachable by a browser, the threat model matters: a malicious *web page* in the user's browser could try to
call `http://127.0.0.1:8731` (CSRF) or resolve its own domain to 127.0.0.1 (DNS rebinding). Mitigations: bearer token in a header (cross-site pages cannot set it without a
CORS preflight, which is never granted), Host and Origin checks, JSON-only POSTs, loopback-only bind, and strict argument validation.
Device-supplied strings (attacker-controlled) are escaped on the server and rendered only via `textContent` in the browser, under a CSP that forbids inline script.

Interaction design: blocked devices are listed first and coloured red; ordinary overrides need a confirmation; a BadUSB-signature
override requires typing the word `ALLOW`; enabling enforce mode warns that unwhitelisted USB keyboards will be disconnected; a Panic button is always reachable.

## 4. Implementation summary

| File | Responsibility | Approx. lines |
|---|---|---|
| `lib/usbfw-lib.sh` | config, logging, descriptor parser, classifier, whitelist, policy, enforcement, mount options | ~390 |
| `bin/usbfw-guard` | udev entry point, input validation | ~50 |
| `bin/usbfw-mount` | allow-list, mount, verify, umount, state | ~110 |
| `bin/usbfw` | operator CLI | ~245 |
| `ui/usbfw-ui.py` | web backend: auth, validation, API → CLI | ~370 |
| `ui/index.html`, `app.js`, `style.css` | dashboard front end (+ demo mode) | ~70 / ~470 / ~150 |
| `udev/85-usbfw.rules` | kernel-event wiring (3 stages) | 25 |
| `systemd/usbfw-lockdown.service` | early-boot lockdown + rescan | 20 |

## 5. Evaluation

### 5.1 Test strategy

* **Unit/functional (`tests/run_tests.sh`, 52 checks):** a fake `/sys/bus/usb` tree is generated with *hand-assembled binary
  descriptors* (pen drive, keyboard, BadUSB storage+keyboard composite, CDC-ECM NIC, hub, audio, truncated, `bLength=0`).
  The real `usbfw-guard`/`usbfw` scripts run against it.
* **Kernel integration (`tests/mount_integration.sh`):** loop-device filesystems mounted through `usbfw-mount`; the kernel's
  mount table is checked, and a script on the stick is executed.
* **Web API (`tests/test_ui.sh`, 54 checks):** the real backend runs against the fake sysfs; includes unauthenticated, wrong-token, foreign-Host (DNS rebinding), foreign-Origin, form-encoded, oversized, path-traversal and command-injection requests (`1-2; rm -rf /`, `$(id)`, backticks, wrong types).
* **Front end (`tests/test_ui_dom.sh`, 42 checks):** the real `app.js` runs in jsdom against mock data and end-to-end against the real backend, including a device whose name is an XSS payload, the type-to-confirm dialog, and a click on *Block now* verified in the fake sysfs.
* **Live (optional):** `tools/fake-badusb-gadget.sh` creates a real storage+keyboard USB gadget.

### 5.2 Result matrix (from the automated tests)

| Device | Descriptor classes | Verdict | Reason |
|---|---|---|---|
| Ordinary flash drive | 08 | ALLOW → mounted hardened | pure storage |
| "Flash drive" + keyboard | 08 + 03 | **BLOCK** | BadUSB signature |
| Unknown keyboard | 03 | BLOCK | HID not whitelisted |
| Whitelisted keyboard | 03 | ALLOW | fingerprint match |
| Same keyboard VID:PID + extra storage interface | 03 + 08 | **BLOCK** | fingerprint mismatch |
| USB Ethernet adapter | 02 + 0a | BLOCK | NET_POLICY |
| Keyboard + NIC | 03 + 02 | BLOCK | hybrid |
| Hub | 09 | ALLOW | ALLOW_HUBS |
| Truncated descriptors | — | BLOCK | malformed |
| Serial `X"; touch PWNED; echo "` | 08 | ALLOW, **no command executed** | sanitization |
| Already-authorized BadUSB device | 08 + 03 | **de-authorized** | scan/enforcement |

Kernel test on ext4 loop device: mount table showed `noexec,nosuid,nodev`; executing `payload.sh` directly returned exit code 126.

### 5.3 Observations / lessons

* An early version compared `ALLOW_HUBS=yes` with the string `allow`, silently blocking hubs; the unit tests caught it — a
  reminder that a policy engine needs a test per branch.
* `noexec` is **not** a sandbox: `sh payload.sh` still runs the script because the interpreter (on an exec-capable mount) is what `execve()`s.

## 6. Limitations

See README §6. In short: byte-exact clones, interpreter bypass of `noexec`, DMA attacks, malicious firmware in whitelisted
devices, and no Windows port.

## 7. Future work

* **Behavioural HID detection:** read `evdev` events of newly authorized keyboards and de-authorize on inhuman typing speed (>~20 keys/s) or a burst starting within ~1 s of enumeration.
* **Per-user accounts / polkit** for the dashboard instead of one shared token; a native desktop prompt when a device is blocked.
* **Port-pinned trust:** bind whitelist entries to a physical port path (`1-2.3`), so a trusted keyboard works only where it was approved.
* **Real-browser test matrix** (Playwright) for the dashboard.
* **Windows port:** `WM_DEVICECHANGE` + SetupAPI/`pnputil` to disable the new device node.
* **Mount sandbox:** mount in a separate mount namespace + `nosymfollow`, scan with ClamAV on insertion.
* **eBPF/LSM:** deny `execve` from any mount that lacks `noexec` and is marked removable.

## 8. References

1. Linux kernel documentation — *USB: authorizing (or not) your USB devices to connect to the system* (`Documentation/usb/authorization.rst`).
2. Linux kernel documentation — *sysfs-bus-usb* ABI (`authorized`, `authorized_default`, `descriptors`).
3. USB-IF — *Universal Serial Bus Specification 2.0*, ch. 9 (Device Framework), and *Device Class Definition for HID 1.11*.
4. `udev(7)`, `udevadm(8)`, `systemd-run(1)`, `mount(8)`, `findmnt(8)`.
5. Nohl, K., Krißler, S., Lehmann, J. — *BadUSB — On Accessories that Turn Evil* (Black Hat USA 2014).
6. USBGuard project documentation (`usbguard.github.io`) — a production implementation of the same kernel mechanism.
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
