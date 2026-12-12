'use strict';
/* Front-end tests: runs the real ui/app.js inside jsdom.
 *
 *   DEMO mode   : no backend, built-in mock data
 *   LIVE mode   : talks to the real usbfw-ui.py + Bash engine over HTTP (set UI_URL and UI_TOKEN)
 *
 * Needs:  npm install jsdom      (dev-only; the dashboard itself has zero dependencies)
 * Run via tests/test_ui_dom.sh
 */
//#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');

const UI = path.join(__dirname, '..', 'ui');
const html = fs.readFileSync(path.join(UI, 'index.html'), 'utf8').replace('<script src="app.js"></script>', '');
const appJs = fs.readFileSync(path.join(UI, 'app.js'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let pass = 0, fail = 0;
const check = (name, cond) => { if (cond) { pass++; console.log('  \x1b[32mPASS\x1b[0m ' + name); } else { fail++; console.log('  \x1b[31mFAIL\x1b[0m ' + name); } };

async function boot({ url, token, live }) {
  const dom = new JSDOM(html, {
    url, runScripts: 'outside-only', pretendToBeVisual: true,
    beforeParse(w) {
      // jsdom has no <dialog>.showModal and no fetch: provide minimal stand-ins
      w.HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', ''); };
      w.HTMLDialogElement.prototype.close = function () { this.removeAttribute('open'); };
      if (token) w.sessionStorage.setItem('usbfw-token', token);
      if (live) w.fetch = (u, o) => fetch(new URL(u, live), o);
      w.__errors = [];
      w.addEventListener('error', (e) => w.__errors.push(String(e.message)));
    },
  });
  dom.window.eval(appJs);
  return dom;
}
const $ = (d, s) => d.window.document.querySelector(s);
const $$ = (d, s) => [...d.window.document.querySelectorAll(s)];
const btn = (d, text) => $$(d, 'button').find((b) => b.textContent.trim() === text);
const click = (el) => el.dispatchEvent(new el.ownerDocument.defaultView.MouseEvent('click', { bubbles: true }));

function staticChecks() {
  console.log('== static safety checks on app.js ==');
  for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'localStorage'])
    check('app.js never uses ' + bad, !appJs.replace(/dom\.window\.eval/g, '').includes(bad));
  check('index.html has no inline <script> or on* handlers', !/<script(?![^>]*\bsrc=)/i.test(fs.readFileSync(path.join(UI, 'index.html'), 'utf8')) && !/\son[a-z]+=/i.test(html));
  check('index.html has no external resources', !/(src|href)=["']https?:/i.test(html));
}

async function demoTests() {
  console.log('== DEMO mode (mock backend) ==');
  const d = await boot({ url: 'http://127.0.0.1:8731/index.html#demo' });
  await sleep(400);
  check('no script errors on load', d.window.__errors.length === 0);
  check('demo banner visible', !$(d, '#demo-banner').hidden);
  check('renders 4 device cards', $$(d, '.device').length === 4);
  check('header shows Lockdown ACTIVE', $(d, '#pills').textContent.includes('Lockdown ACTIVE'));
  check('BadUSB device flagged and listed first (blocked first)', $$(d, '.device')[0].textContent.includes('BadUSB signature') || $$(d, '.device')[0].classList.contains('bad'));
  check('blocked cards are red', $$(d, '.device.bad').length === 2);

  // allow BadUSB => type-to-confirm dialog
  const badCard = $$(d, '.device').find((c) => c.textContent.includes('Flash Drive'));
  click([...badCard.querySelectorAll('button')].find((b) => b.textContent === 'Allow & trust'));
  await sleep(50);
  check('BadUSB override opens a dialog', $(d, '#dlg').hasAttribute('open'));
  check('dialog is styled as danger', $(d, '#dlg').classList.contains('danger'));
  check('OK is disabled until the word is typed', $(d, '#dlg-ok').disabled === true);
  const input = $(d, '#dlg-input');
  input.value = 'allow'; input.dispatchEvent(new d.window.Event('input'));
  check('wrong text keeps OK disabled', $(d, '#dlg-ok').disabled === true);
  input.value = 'ALLOW'; input.dispatchEvent(new d.window.Event('input'));
  check('typing ALLOW enables OK', $(d, '#dlg-ok').disabled === false);
  click($(d, '#dlg-ok'));
  await sleep(500);
  check('device is now authorized (card no longer red)', $$(d, '.device.bad').length === 1);
  check('success toast shown', $$(d, '.toast').some((t) => t.textContent.includes('Authorized')));

  // cancel path
  const nic = $$(d, '.device').find((c) => c.textContent.includes('LAN'));
  click([...nic.querySelectorAll('button')].find((b) => b.textContent === 'Allow once'));
  await sleep(50);
  click($(d, '#dlg-cancel'));
  await sleep(300);
  check('cancel leaves device blocked', $$(d, '.device.bad').length === 1);

  // simulate plug-in raises an alert
  const before = $$(d, '.toast').length;
  click($(d, '#btn-simulate'));
  await sleep(2600);
  check('simulated BadUSB plug-in raises an alert toast', $$(d, '.toast').some((t) => t.textContent.includes('BadUSB attempt blocked')) || $$(d, '.toast').length > before);
  check('5 devices after plug-in', $$(d, '.device').length === 5);

  // tabs
  click(btn(d, 'Whitelist')); await sleep(300);
  check('whitelist tab shows the table', $$(d, '#tab-whitelist tbody tr').length >= 1 && !$(d, '#tab-whitelist').hidden);
  click(btn(d, 'Storage')); await sleep(300);
  check('storage tab lists the mount with hardening chips', $(d, '#tab-storage').textContent.includes('noexec'));
  click(btn(d, 'Event log')); await sleep(500);
  check('log tab shows entries', $$(d, '#tab-log .ln').length >= 5);
  click($$(d, '#tab-log .seg button').find((b) => b.textContent === 'ALERT')); await sleep(300);
  check('log ALERT filter hides INFO lines', $$(d, '#tab-log .ln').length > 0 && $$(d, '#tab-log .lv.INFO').length === 0);
  click(btn(d, 'Settings')); await sleep(300);
  check('settings tab has 8 policy selects', $$(d, '#tab-settings select').length === 8);
  check('no script errors after navigating', d.window.__errors.length === 0);
  d.window.close(); //#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
}

async function liveTests(base, token) {
  console.log('== LIVE mode (real backend + Bash engine + fake sysfs) ==');
  const d = await boot({ url: base + '/#token=' + token, token: null, live: base });
  await sleep(1500);
  check('token removed from the address bar', !d.window.location.href.includes('token='));
  check('no script errors', d.window.__errors.length === 0);
  check('login overlay hidden (authenticated)', $(d, '#login').hidden);
  check('renders the fixture devices', $$(d, '.device').length === 4);
  check('BadUSB fixture shown as blocked with signature chip', $$(d, '.device').some((c) => c.classList.contains('bad') && c.textContent.includes('BadUSB signature')));

  // XSS: the fixture contains a device whose product is "<b>pwn</b>" and manufacturer "<img onerror>"
  check('hostile device strings create no <img>/<script>/<b> elements', $$(d, '#tab-devices img, #tab-devices script, #tab-devices b').length === 0);
  check('hostile strings rendered only as text', $(d, '#tab-devices').textContent.includes('pwn'));

  // block the pen drive through the UI -> real CLI -> fake sysfs
  const pen = $$(d, '.device').find((c) => c.textContent.includes('Cruzer'));
  click([...pen.querySelectorAll('button')].find((b) => b.textContent === 'Block now'));
  await sleep(50);
  click($(d, '#dlg-ok'));
  await sleep(2600);
  const authFile = path.join(process.env.SYSFS_ROOT, 'devices/pci0000:00/0000:00:14.0/usb1/1-1/authorized');
  check('clicking Block now deauthorized the device in sysfs', fs.readFileSync(authFile, 'utf8').trim() === '0');
  check('UI now shows that card as blocked', $$(d, '.device.bad').length === 3);

  click(btn(d, 'Event log')); await sleep(2200);
  check('log tab shows the MANUAL-BLOCK event', $(d, '#tab-log').textContent.includes('MANUAL-BLOCK'));
  d.window.close();

  console.log('== LIVE mode: wrong token ==');
  const d2 = await boot({ url: base + '/', token: 'wrong-token-wrong-token-wrong-token-1234', live: base });
  await sleep(1500);
  check('wrong token shows the login overlay', !$(d2, '#login').hidden);
  d2.window.close();
}

(async () => {
  staticChecks();
  await demoTests();
  if (process.env.UI_URL && process.env.UI_TOKEN) await liveTests(process.env.UI_URL, process.env.UI_TOKEN);
  console.log(`\n${fail ? '\x1b[31m' + fail + ' FAILED\x1b[0m, ' : '\x1b[32mALL '}${pass} ${fail ? 'passed' : 'FRONT-END TESTS PASSED'}\x1b[0m`);
  process.exit(fail ? 1 : 0);
})();
