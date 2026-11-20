'use strict';
/* usbfw dashboard. No frameworks and no HTML-string injection: every string that originates from a USB device
   is inserted with textContent, so a hostile device name cannot inject markup or script. */
(() => {
  const $ = (s, r = document) => r.querySelector(s);

  // Tiny DOM builder: h('div', {class:'x', onclick:fn}, child, 'text', ...)
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? '' : v);
    }
    for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
    return e;
  }

  // ---------------------------------------------------------------- state --
  const params = new URLSearchParams(location.hash.slice(1));
  const DEMO = params.has('demo') || window.__USBFW_DEMO__ === true;
  // sessionStorage only (cleared when the tab closes); guarded because some embedded contexts forbid storage
  const store = {
    get(k) { try { return sessionStorage.getItem(k) || ''; } catch (_) { return ''; } },
    set(k, v) { try { sessionStorage.setItem(k, v); } catch (_) { /* ignore */ } },
  };
  let token = store.get('usbfw-token');
  if (params.get('token')) {
    token = params.get('token');
    store.set('usbfw-token', token);
    try { history.replaceState(null, '', location.pathname); } catch (_) { /* ignore */ }   // keep the token out of the address bar/history
  }
  let state = null;
  let tab = 'devices';
  let logFilter = 'ALL';
  let online = true;
  let knownBlocked = null;           // set of "busid|fingerprint" that already raised an alert
  let unseenAlerts = 0;
  let busy = false;

  // ------------------------------------------------------------------ api --
  async function api(path, body) {
    if (DEMO) return mockApi(path, body);
    const opt = { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' };
    if (body !== undefined) {
      opt.method = 'POST';
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    const res = await fetch(path, opt);
    if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
    let data = {};
    try { data = await res.json(); } catch (_) { /* ignore */ }
    if (!res.ok) throw new Error(data.error || res.statusText);
    return data;
  }

  function showLogin() { $('#login').hidden = false; }
  $('#token-save').addEventListener('click', () => {
    token = $('#token-input').value.trim();
    store.set('usbfw-token', token);
    $('#login').hidden = true;
    refresh();
  });

  // ------------------------------------------------------------- UI utils --
  function toast(title, msg, kind = 'info', ms = 5000) {
    const t = h('div', { class: 'toast ' + kind }, h('b', {}, title), msg || '');
    $('#toasts').append(t);
    setTimeout(() => t.remove(), ms);
  }

  // confirm dialog; with opts.requireText the user must type that word to enable OK
  function confirmDialog({ title, body, okLabel = 'OK', danger = false, requireText = null }) {
    return new Promise((resolve) => {
      const dlg = $('#dlg'), ok = $('#dlg-ok'), cancel = $('#dlg-cancel'), input = $('#dlg-input');
      $('#dlg-title').textContent = title;
      $('#dlg-body').textContent = body;
      ok.textContent = okLabel;
      ok.className = 'btn ' + (danger ? 'danger' : 'primary');
      dlg.classList.toggle('danger', danger);
      const extra = $('#dlg-extra');
      extra.hidden = !requireText;
      input.value = '';
      if (requireText) {
        $('#dlg-label').textContent = 'Type ' + requireText + ' to confirm';
        ok.disabled = true;
        input.oninput = () => { ok.disabled = input.value.trim() !== requireText; };
      } else { ok.disabled = false; input.oninput = null; }
      const done = (v) => { dlg.close(); ok.onclick = cancel.onclick = null; dlg.oncancel = null; resolve(v); };
      ok.onclick = () => done(true);
      cancel.onclick = () => done(false);
      dlg.oncancel = (e) => { e.preventDefault(); done(false); };
      dlg.showModal();
    });
  }

  async function act(path, body, okTitle) {
    if (busy) return;
    busy = true;
    try {
      const r = await api(path, body);
      toast(r.ok ? okTitle : 'Action failed', (r.message || '').split('\n').slice(0, 4).join('\n'), r.ok ? 'ok' : 'bad');
    } catch (e) {
      toast('Request failed', e.message, 'bad');
    } finally {
      busy = false;
      refresh();
    }
  }

  // ----------------------------------------------------------- rendering --
  function chipClass(label) {
    if (label.startsWith('HID')) return 'chip hid';
    if (label === 'storage') return 'chip stor';
    if (['cdc-comm', 'cdc-data', 'wireless'].includes(label)) return 'chip net';
    return 'chip';
  }

  function renderPills() {
    const s = state && state.status, p = $('#pills');
    p.replaceChildren();
    if (!s) return;
    const lk = s.lockdown;
    if (lk.controllers === 0) p.append(h('span', { class: 'pill mute' }, 'no USB controllers'));
    else p.append(h('span', { class: 'pill ' + (lk.active ? 'ok' : 'bad') },
      lk.active ? 'Lockdown ACTIVE' : `Lockdown INCOMPLETE (${lk.locked}/${lk.controllers})`));
    p.append(h('span', { class: 'pill ' + (s.mode === 'enforce' ? 'ok' : 'warn') }, 'Mode: ' + s.mode.toUpperCase()));
    p.append(h('span', { class: 'pill ' + (online ? 'mute' : 'bad') }, online ? 'v' + s.version : 'offline'));
  }

  function stat(k, v, cls, note) {
    return h('div', { class: 'stat' }, h('div', { class: 'k' }, k), h('div', { class: 'v ' + (cls || '') }, v),
      note ? h('div', { class: 'n' }, note) : null);
  }

  function deviceCard(d) {
    const blockedNow = !d.authorized;
    const risky = d.authorized && d.verdict === 'BLOCK' && !d.whitelisted;   // let through by audit/manual override
    const cls = blockedNow ? 'bad' : risky ? 'warn' : 'ok';
    const status = blockedNow ? 'BLOCKED' : risky ? 'AUTHORIZED (policy says block)' : 'AUTHORIZED';
    const name = d.product || d.manufacturer || 'Unknown device';
    const actions = [];

    if (blockedNow) {
      actions.push(h('button', { class: 'btn', type: 'button', onclick: () => allow(d, false) }, 'Allow once'));
      actions.push(h('button', { class: 'btn primary', type: 'button', onclick: () => allow(d, true) }, 'Allow & trust'));
    } else {
      actions.push(h('button', { class: 'btn danger', type: 'button', onclick: () => block(d) }, 'Block now'));
      if (!d.whitelisted && d.verdict === 'BLOCK')
        actions.push(h('button', { class: 'btn', type: 'button', onclick: () => trust(d) }, 'Trust (whitelist)'));
    }

    return h('article', { class: 'device ' + cls },
      h('div', { class: 'row1' },
        h('div', {}, h('span', { class: 'name' }, name),
          d.manufacturer && d.product ? h('span', { class: 'ids' }, '  by ' + d.manufacturer) : null),
        h('span', { class: 'pill ' + cls }, status)),
      h('div', { class: 'ids mono' }, `bus ${d.busid}  ·  ${d.vid}:${d.pid}  ·  serial ${d.serial}  ·  ${d.removable} port`),
      h('div', { class: 'chips' },
        d.classes.length ? d.classes.map((c) => h('span', { class: chipClass(c) }, c)) : h('span', { class: 'chip' }, 'no interfaces'),
        d.badusb ? h('span', { class: 'chip hid' }, 'BadUSB signature') : null,
        d.whitelisted ? h('span', { class: 'chip ok' }, 'whitelisted') : null,
        d.internal ? h('span', { class: 'chip ok' }, 'internal port') : null,
        d.malformed ? h('span', { class: 'chip hid' }, 'malformed descriptors') : null),
      h('div', { class: 'reason ' + (d.verdict === 'BLOCK' ? 'bad' : '') }, 'Policy: ' + d.verdict + ' - ' + d.reason),
      h('div', { class: 'fp', title: d.fingerprint }, 'descriptor SHA-256 ' + d.fingerprint.slice(0, 24) + '...'),
      h('div', { class: 'actions' }, actions));
  }

  function renderDevices() {
    const root = $('#tab-devices'), s = state.status;
    root.replaceChildren();
    root.append(
      h('div', { class: 'stats' },
        stat('Lockdown', s.lockdown.active ? 'Active' : 'Partial', s.lockdown.active ? 'ok' : 'bad', `${s.lockdown.locked}/${s.lockdown.controllers} host controllers`),
        stat('Authorized', s.authorized, 'ok', 'drivers attached'),
        stat('Held / blocked', s.held, s.held ? 'bad' : '', 'no driver bound'),
        stat('Alerts logged', s.alerts, s.alerts ? 'warn' : '', 'since log start'),
        stat('Whitelist', s.whitelist, '', 'trusted devices')),
      h('div', { class: 'toolbar' },
        h('h2', { class: 'grow' }, 'Attached USB devices'),
        h('button', { class: 'btn', type: 'button', onclick: () => act('/api/scan', {}, 'Rescan complete') }, 'Re-scan now')));
    if (!state.devices.length) {
      root.append(h('div', { class: 'empty' }, 'No USB devices attached (root hubs are hidden). Plug something in - it will appear here within seconds.'));
      return;
    }
    const sorted = [...state.devices].sort((a, b) => Number(a.authorized) - Number(b.authorized) || a.busid.localeCompare(b.busid, undefined, { numeric: true }));
    root.append(h('div', { class: 'devices' }, sorted.map(deviceCard)));
  }

  function renderWhitelist() {
    const root = $('#tab-whitelist');
    root.replaceChildren(
      h('h2', {}, 'Whitelist'),
      h('p', { class: 'lead' }, 'Entries are pinned to VID:PID + serial + the SHA-256 of the full descriptor set. A clone with an extra hidden interface will not match.'),
      h('div', { class: 'toolbar' },
        h('button', { class: 'btn', type: 'button', onclick: trustAll }, 'Trust all attached devices that policy would block')));
    if (!state.whitelist.length) { root.append(h('div', { class: 'empty' }, 'The whitelist is empty.')); return; }
    root.append(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['#', 'VID:PID', 'Serial', 'Descriptor SHA-256', 'Comment', 'Added', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, state.whitelist.map((w) => h('tr', {},
        h('td', {}, w.n), h('td', { class: 'mono' }, w.id), h('td', { class: 'mono' }, w.serial),
        h('td', { class: 'fp', title: w.fingerprint }, w.fingerprint === '*' ? '* (any)' : w.fingerprint.slice(0, 20) + '...'),
        h('td', {}, w.comment), h('td', {}, w.date),
        h('td', {}, h('button', { class: 'btn small danger', type: 'button', onclick: () => removeWl(w) }, 'Remove'))))))));
  }

  function renderStorage() {
    const root = $('#tab-storage'), c = state.config;
    root.replaceChildren(
      h('h2', {}, 'Storage'),
      h('p', { class: 'lead' }, `Pure mass-storage devices are mounted by usbfw under ${c.MOUNT_BASE} with nosuid, nodev, noexec` +
        (c.MOUNT_READONLY === 'yes' ? ', read-only' : '') + '. Allowed filesystems: ' + c.ALLOWED_FS + '.'));
    if (!state.mounts.length) { root.append(h('div', { class: 'empty' }, 'No USB filesystems are mounted by usbfw.')); return; }
    root.append(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Device', 'Mount point', 'Flags', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, state.mounts.map((m) => h('tr', {},
        h('td', { class: 'mono' }, m.dev), h('td', { class: 'mono' }, m.mountpoint),
        h('td', {}, ['noexec', 'nosuid', 'nodev'].map((f) => h('span', { class: 'chip ok' }, f))),
        h('td', {}, h('button', { class: 'btn small', type: 'button', onclick: () => act('/api/eject', { dev: m.dev }, 'Ejected ' + m.dev) }, 'Eject'))))))));
  }

  const SETTINGS = [
    ['MODE', 'Operating mode', 'Enforce blocks per policy. Audit authorizes everything and only logs what would have been blocked (safe for first runs).', ['enforce', 'audit']],
    ['HID_POLICY', 'Unknown keyboards / mice', 'What to do with a plain HID device that is not whitelisted. Storage+HID combos are always blocked.', ['block', 'allow']],
    ['NET_POLICY', 'Unknown network / wireless adapters', 'USB Ethernet, RNDIS, Bluetooth dongles.', ['block', 'allow']],
    ['OTHER_POLICY', 'Other device classes', 'Audio, video, printers, vendor-specific devices.', ['allow', 'block']],
    ['ALLOW_HUBS', 'Allow USB hubs', 'Devices behind a hub are still judged individually.', ['yes', 'no']],
    ['TRUST_INTERNAL', 'Trust internal ports', 'Devices the firmware reports as non-removable (built-in webcam, keyboard, Bluetooth).', ['yes', 'no']],
    ['NOTIFY', 'Desktop notifications', 'Send a desktop notification from the daemon when a device is blocked.', ['yes', 'no']],
    ['MOUNT_READONLY', 'Mount USB storage read-only', 'Extra protection against writes to (and from) untrusted media.', ['yes', 'no']],
  ];

  function renderSettings() {
    const root = $('#tab-settings'), c = state.config, lk = state.status.lockdown;
    root.replaceChildren(
      h('h2', {}, 'Settings'),
      h('p', { class: 'lead' }, 'Changes are written to /etc/usbfw/usbfw.conf and take effect for the next device event.'),
      h('div', { class: 'settings' }, SETTINGS.map(([key, title, desc, opts]) => {
        const sel = h('select', { 'aria-label': title, onchange: () => setConfig(key, sel.value, title) },
          opts.map((o) => h('option', { value: o, selected: c[key] === o }, o)));
        return h('div', { class: 'setting' }, h('div', {}, h('div', { class: 't' }, title), h('div', { class: 'd' }, desc)), sel);
      })),
      h('div', { class: 'group-title' }, 'Kernel lockdown'),
      h('div', { class: 'setting' },
        h('div', {}, h('div', { class: 't' }, 'Hold new devices until approved'),
          h('div', { class: 'd' }, `authorized_default is set on ${lk.locked} of ${lk.controllers} USB host controllers.`)),
        h('div', { class: 'actions' },
          h('button', { class: 'btn primary', type: 'button', onclick: () => act('/api/lockdown', { state: 'on' }, 'Lockdown enabled') }, 'Lockdown on'),
          h('button', { class: 'btn', type: 'button', onclick: lockdownOff }, 'Lockdown off'))),
      h('div', { class: 'group-title' }, 'Browser alerts'),
      h('div', { class: 'setting' },
        h('div', {}, h('div', { class: 't' }, 'Desktop notifications from this page'), h('div', { class: 'd' }, 'Show a browser notification when a new device is blocked while this tab is open.')),
        h('button', { class: 'btn', type: 'button', onclick: enableNotifications }, ('Notification' in window) ? 'Status: ' + Notification.permission + ' (click to request)' : 'Unsupported')),
      h('div', { class: 'group-title' }, 'Emergency'),
      h('div', { class: 'danger-zone' },
        h('div', {}, h('strong', {}, 'Panic: disable lockdown and authorize everything'), h('p', {}, 'Use this if a legitimate keyboard or mouse got locked out.')),
        h('button', { class: 'btn danger', type: 'button', onclick: panic }, 'Panic')));
  }

  let lastLogJson = '';
  async function renderLog() {
    const root = $('#tab-log');
    let lines = [];
    try { lines = (await api('/api/log?n=300')).lines; } catch (_) { return; }
    const key = JSON.stringify(lines) + logFilter;
    if (key === lastLogJson && root.childElementCount) return;
    lastLogJson = key;
    const prev = $('.log', root);
    const atBottom = !prev || prev.scrollHeight - prev.scrollTop - prev.clientHeight < 40;
    const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Filter' },
      ['ALL', 'ALERT', 'INFO', 'AUDIT'].map((f) => h('button', { type: 'button', 'aria-pressed': String(logFilter === f),
        onclick: () => { logFilter = f; lastLogJson = ''; renderLog(); } }, f)));
    const view = lines.filter((l) => logFilter === 'ALL' || l.level === logFilter);
    const box = h('div', { class: 'log', tabindex: '0' }, view.length ? view.map((l) =>
      h('div', { class: 'ln' }, h('span', { class: 'ts' }, l.ts + ' '), h('span', { class: 'lv ' + l.level }, l.level), ' ' + l.msg))
      : h('div', { class: 'ts' }, 'No log entries yet.'));
    root.replaceChildren(h('div', { class: 'toolbar' }, h('h2', { class: 'grow' }, 'Event log'), seg), box);
    if (atBottom) box.scrollTop = box.scrollHeight; else if (prev) box.scrollTop = prev.scrollTop;
  }

  function render() {
    renderPills();
    if (!state) return;
    ({ devices: renderDevices, whitelist: renderWhitelist, storage: renderStorage, settings: renderSettings }[tab] || (() => {}))();
    if (tab === 'log') renderLog();
    document.title = (unseenAlerts ? `(${unseenAlerts}) ` : '') + 'usbfw - USB Hardware Firewall';
  }

  // ------------------------------------------------------------- actions --
  async function allow(d, permanent) {
    const name = d.product || 'this device';
    if (d.badusb) {
      const ok = await confirmDialog({
        title: 'This looks like a BadUSB attack', danger: true, okLabel: 'Allow anyway', requireText: 'ALLOW',
        body: `${name} (${d.vid}:${d.pid}) presents itself as BOTH a storage device and a keyboard/mouse. ` +
              'Legitimate devices almost never do this. Authorizing it lets it type into this computer.' +
              (permanent ? '\n\nIt will also be whitelisted permanently.' : '')
      });
      if (!ok) return;
      return act('/api/allow', { busid: d.busid, permanent, force: true }, 'Authorized ' + d.busid);
    }
    const ok = await confirmDialog({
      title: permanent ? 'Allow and trust device?' : 'Allow device once?', okLabel: permanent ? 'Allow & trust' : 'Allow',
      body: `${name} (${d.vid}:${d.pid})\nClasses: ${d.classes.join(', ') || 'none'}\nReason it was blocked: ${d.reason}` +
            (permanent ? '\n\nIt will be added to the whitelist.' : '\n\nIt stays authorized until unplugged.')
    });
    if (ok) act('/api/allow', { busid: d.busid, permanent, force: false }, 'Authorized ' + d.busid);
  }
  async function block(d) {
    if (await confirmDialog({ title: 'Block device now?', danger: true, okLabel: 'Block', body: `${d.product || d.busid} (${d.vid}:${d.pid}) will be deauthorized and its drivers unbound.` }))
      act('/api/block', { busid: d.busid }, 'Blocked ' + d.busid);
  }
  async function trust(d) {
    if (await confirmDialog({ title: 'Add to whitelist?', okLabel: 'Trust', body: `${d.product || d.busid} (${d.vid}:${d.pid}) will be trusted by VID:PID, serial and descriptor fingerprint.` }))
      act('/api/whitelist/add', { busid: d.busid }, 'Whitelisted ' + d.busid);
  }
  async function trustAll() {
    if (await confirmDialog({ title: 'Trust everything attached?', okLabel: 'Trust all',
      body: 'Every attached device that the policy would otherwise block will be whitelisted. Only do this when you recognize every device on the list.' }))
      act('/api/whitelist/current', {}, 'Whitelist updated');
  }
  async function removeWl(w) {
    if (await confirmDialog({ title: 'Remove from whitelist?', danger: true, okLabel: 'Remove', body: `${w.id} (${w.comment || 'no comment'})` }))
      act('/api/whitelist/remove', { n: w.n }, 'Entry removed');
  }
  async function setConfig(key, value, title) {
    if (key === 'MODE' && value === 'enforce') {
      const ok = await confirmDialog({ title: 'Switch to ENFORCE mode?', danger: true, okLabel: 'Enforce',
        body: 'Attached devices will be re-evaluated immediately. A USB keyboard or mouse that is not whitelisted will be disconnected. Whitelist it first if you depend on it.' });
      if (!ok) return refresh();
    }
    act('/api/config', { key, value }, `${title}: ${value}`);
  }
  async function lockdownOff() {
    if (await confirmDialog({ title: 'Disable lockdown?', danger: true, okLabel: 'Disable', body: 'New devices will be authorized by the kernel immediately, before any policy check. Only the udev hook (if still active) can revoke them afterwards.' }))
      act('/api/lockdown', { state: 'off' }, 'Lockdown disabled');
  }
  async function panic() {
    if (await confirmDialog({ title: 'PANIC: authorize everything?', danger: true, okLabel: 'Panic', requireText: 'PANIC',
      body: 'Lockdown will be disabled and every attached USB device authorized, including anything that is currently blocked.' }))
      act('/api/panic', {}, 'All devices authorized');
  }
  function enableNotifications() {
    if (!('Notification' in window)) return;
    Notification.requestPermission().then(() => render());
  }

  // --------------------------------------------------------- alert logic --
  function detectNewBlocks() {
    const cur = new Set();
    for (const d of state.devices) if (d.verdict === 'BLOCK') cur.add(d.busid + '|' + d.fingerprint);
    if (knownBlocked !== null) {
      for (const d of state.devices) {
        const k = d.busid + '|' + d.fingerprint;
        if (d.verdict === 'BLOCK' && !d.authorized && !knownBlocked.has(k)) {
          unseenAlerts++;
          toast(d.badusb ? 'BadUSB attempt blocked' : 'USB device blocked', `${d.product || 'Unknown'} (${d.vid}:${d.pid})\n${d.reason}`, 'bad', 9000);
          if ('Notification' in window && Notification.permission === 'granted' && document.hidden)
            new Notification('usbfw: device blocked', { body: `${d.product || d.vid + ':' + d.pid} - ${d.reason}` });
        }
      }
    }
    knownBlocked = cur;
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { unseenAlerts = 0; render(); } });

  // -------------------------------------------------------------- polling --
  async function refresh() {
    if (!DEMO && !token) { showLogin(); return; }
    try {
      state = await api('/api/state');
      online = true;
      detectNewBlocks();
    } catch (e) {
      if (e.message !== 'unauthorized') online = false;
    }
    render();
  }

  // ----------------------------------------------------------------- tabs --
  function selectTab(name) {
    tab = name;
    document.querySelectorAll('.tab').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
    document.querySelectorAll('.panel').forEach((p) => { p.hidden = p.id !== 'tab-' + name; });
    if (name === 'log') lastLogJson = '';
    if (name === 'devices') { unseenAlerts = 0; }
    render();
  }
  document.querySelectorAll('.tab').forEach((b) => b.addEventListener('click', () => selectTab(b.dataset.tab)));

  // ============================================================ DEMO MODE ==
  // A tiny in-browser fake of the backend so the UI can be shown without root or hardware.
  const hex = (seed) => { let s = '', x = seed; for (let i = 0; i < 64; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; s += (x >> 8 & 15).toString(16); } return s; };
  const mk = (o) => Object.assign({ manufacturer: '', product: '', serial: '-', removable: 'removable', classes: [], ifaces: [], authorized: false,
    verdict: 'ALLOW', reason: '', badusb: false, whitelisted: false, internal: false, malformed: false, fingerprint: hex(o.pid.length * 7 + parseInt(o.pid, 16)) }, o);
  const mock = {
    config: { MODE: 'enforce', HID_POLICY: 'block', NET_POLICY: 'block', OTHER_POLICY: 'allow', ALLOW_HUBS: 'yes', TRUST_INTERNAL: 'yes', NOTIFY: 'yes', MOUNT_READONLY: 'no',
      ALLOWED_FS: 'vfat exfat ntfs ntfs3 ext2 ext3 ext4 iso9660 udf', MOUNT_BASE: '/media/usbfw' },
    lockdown: true,
    devices: [
      mk({ busid: '1-1', vid: '046d', pid: 'c534', serial: 'KBD00417', manufacturer: 'Logitech', product: 'Wireless Receiver', authorized: true, classes: ['HID-keyboard', 'HID-mouse'], ifaces: ['03:01:01', '03:01:02'], reason: 'whitelisted by administrator', whitelisted: true }),
      mk({ busid: '1-2', vid: '0781', pid: '5567', serial: '4C530001', manufacturer: 'SanDisk', product: 'Cruzer Blade', authorized: true, classes: ['storage'], ifaces: ['08:06:50'], reason: 'pure mass-storage (will be mounted noexec,nosuid,nodev)' }),
      mk({ busid: '1-3', vid: '1234', pid: 'abcd', serial: 'EVIL0001', manufacturer: 'Totally', product: 'Flash Drive', classes: ['storage', 'HID-keyboard'], ifaces: ['08:06:50', '03:01:01'], verdict: 'BLOCK', reason: 'BadUSB signature: mass-storage + HID keyboard/mouse in one device', badusb: true }),
      mk({ busid: '1-4', vid: '0bda', pid: '8153', serial: 'NIC1', manufacturer: 'Realtek', product: 'USB 10/100/1000 LAN', classes: ['cdc-comm', 'cdc-data'], ifaces: ['02:06:00', '0a:00:00'], verdict: 'BLOCK', reason: 'unknown USB network/wireless adapter (not whitelisted)' }),
    ],
    whitelist: [{ n: 1, id: '046d:c534', serial: 'KBD00417', fingerprint: hex(42), comment: 'Wireless Receiver', date: '2026-11-18' }],
    mounts: [{ dev: 'sdb1', mountpoint: '/media/usbfw/CRUZER' }],
    log: [
      ['INFO', 'ALLOW  bus=1-1 id=046d:c534 serial=KBD00417 product=\'Wireless Receiver\' :: whitelisted by administrator'],
      ['INFO', 'ALLOW  bus=1-2 id=0781:5567 serial=4C530001 product=\'Cruzer Blade\' :: pure mass-storage (will be mounted noexec,nosuid,nodev)'],
      ['INFO', 'MOUNT  sdb1 -> /media/usbfw/CRUZER type=vfat opts=rw,nosuid,nodev,noexec,noatime'],
      ['ALERT', 'BLOCK  bus=1-3 id=1234:abcd serial=EVIL0001 product=\'Flash Drive\' classes=[storage HID-keyboard] :: BadUSB signature'],
      ['ALERT', 'BLOCK  bus=1-4 id=0bda:8153 serial=NIC1 product=\'USB 10/100/1000 LAN\' :: unknown USB network/wireless adapter'],
    ].map(([level, msg], i) => ({ ts: '2026-11-19 10:0' + i + ':12', level, msg })),
  };
  const logMock = (level, msg) => { const t = new Date(); const p = (n) => String(n).padStart(2, '0');
    mock.log.push({ ts: `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())} ${p(t.getHours())}:${p(t.getMinutes())}:${p(t.getSeconds())}`, level, msg }); };

  function mockState() {
    const d = mock.devices;
    return { status: { version: '1.0.0-demo', mode: mock.config.MODE, hid_policy: mock.config.HID_POLICY, net_policy: mock.config.NET_POLICY,
        lockdown: { controllers: 2, locked: mock.lockdown ? 2 : 0, active: mock.lockdown }, whitelist: mock.whitelist.length,
        authorized: d.filter((x) => x.authorized).length, held: d.filter((x) => !x.authorized).length, alerts: mock.log.filter((l) => l.level === 'ALERT').length },
      devices: d, whitelist: mock.whitelist, mounts: mock.mounts, config: mock.config };
  }
  async function mockApi(path, body) {
    await new Promise((r) => setTimeout(r, 80));
    const dev = body && mock.devices.find((x) => x.busid === body.busid);
    const ok = (message) => ({ ok: true, message });
    switch (path.split('?')[0]) {
      case '/api/state': return mockState();
      case '/api/log': return { lines: mock.log.slice(-300) };
      case '/api/allow':
        if (!dev) return { ok: false, message: 'no such device' };
        if (dev.badusb && !body.force) return { ok: false, message: 'Refusing: storage + HID composite device. Repeat with -y.' };
        dev.authorized = true; logMock('INFO', `MANUAL-ALLOW bus=${dev.busid} id=${dev.vid}:${dev.pid} permanent=${body.permanent ? 1 : 0}`);
        if (body.permanent) { dev.whitelisted = true; mock.whitelist.push({ n: mock.whitelist.length + 1, id: dev.vid + ':' + dev.pid, serial: dev.serial, fingerprint: dev.fingerprint, comment: dev.product, date: '2026-11-19' }); }
        return ok('authorized ' + dev.busid);
      case '/api/block': if (dev) { dev.authorized = false; logMock('ALERT', 'MANUAL-BLOCK bus=' + dev.busid); } return ok('deauthorized');
      case '/api/whitelist/add': if (dev) { dev.whitelisted = true; mock.whitelist.push({ n: mock.whitelist.length + 1, id: dev.vid + ':' + dev.pid, serial: dev.serial, fingerprint: dev.fingerprint, comment: dev.product, date: '2026-11-19' }); } return ok('whitelisted');
      case '/api/whitelist/remove': mock.whitelist = mock.whitelist.filter((w) => w.n !== body.n).map((w, i) => ({ ...w, n: i + 1 })); return ok('removed');
      case '/api/whitelist/current': return ok('nothing new to whitelist');
      case '/api/lockdown': mock.lockdown = body.state === 'on'; return ok('lockdown ' + body.state);
      case '/api/config': mock.config[body.key] = body.value; logMock('INFO', `CONFIG ${body.key}=${body.value}`); return ok(body.key + '=' + body.value);
      case '/api/eject': mock.mounts = mock.mounts.filter((m) => m.dev !== body.dev); return ok('ejected');
      case '/api/panic': mock.devices.forEach((x) => { x.authorized = true; }); mock.lockdown = false; logMock('ALERT', 'PANIC: lockdown disabled'); return ok('all authorized');
      default: return ok('done');
    }
  }
  function simulatePlug() {
    const n = mock.devices.length + 1;
    mock.devices.push(mk({ busid: '1-' + (n + 2), vid: 'dead', pid: String(1000 + n), serial: 'BAD' + n, manufacturer: 'Generic', product: 'USB Flash Disk', classes: ['storage', 'HID-keyboard'],
      ifaces: ['08:06:50', '03:01:01'], verdict: 'BLOCK', badusb: true, reason: 'BadUSB signature: mass-storage + HID keyboard/mouse in one device' }));
    logMock('ALERT', `BLOCK  bus=1-${n + 2} id=dead:${1000 + n} :: BadUSB signature`);
    refresh();
  }

  // ----------------------------------------------------------------- boot --
  if (DEMO) { $('#demo-banner').hidden = false; $('#btn-simulate').addEventListener('click', simulatePlug); }
  selectTab('devices');
  refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 2000);
})();
