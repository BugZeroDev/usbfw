#!/usr/bin/env bash
# ============================================================================
#  tests/test_ui_dom.sh - front-end tests (needs node + `npm install jsdom`)
#
#    cd tests && npm install jsdom && cd .. && ./tests/test_ui_dom.sh
#
#  Runs the dashboard JS in jsdom twice: against built-in mock data (demo mode)
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  and against the REAL backend + Bash engine + fake sysfs tree.
# ============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; SRV_PID=""
trap '[[ -n $SRV_PID ]] && kill "$SRV_PID" 2>/dev/null; rm -rf "$T"' EXIT
command -v node >/dev/null || { echo "node is required"; exit 1; }
if ! (cd "$ROOT/tests" && node -e "require('jsdom')" 2>/dev/null) && [[ -z ${NODE_PATH:-} ]]; then
    echo "jsdom not found: run  (cd tests && npm install jsdom)"; exit 1
fi
# shellcheck source=tests/fixtures.sh
. "$ROOT/tests/fixtures.sh"

mkdev 1-1 0781 5567 "4C530001" removable "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" SanDisk "Cruzer Blade"
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" Totally "Flash Drive"
mkdev 1-3 046d c31c "KBD123"   removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
mkdev 1-4 dead beef 'x"<script>alert(1)</script>' removable "$(devdesc dead beef) $(cfg 1 "$STORAGE_IF")" '<img src=x onerror=alert(1)>' '<b>pwn</b>'
for b in 1-1 1-2 1-3 1-4; do "$GUARD" add "$(devpath "$b")"; done

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
TOKEN="fedcba9876543210fedcba9876543210fedcba9876543210"
printf '%s\n' "$TOKEN" > "$T/ui.token" #  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
export USBFW_UI_TOKEN_FILE="$T/ui.token" USBFW_BIN="$CLI"
python3 "$ROOT/ui/usbfw-ui.py" --port "$PORT" >"$T/server.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.1; done

UI_URL="http://127.0.0.1:$PORT" UI_TOKEN="$TOKEN" node "$ROOT/tests/ui_dom_test.js"
