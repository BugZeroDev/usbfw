#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2016   # vars are consumed through eval in check()
# ============================================================================
#  tests/test_ui.sh - starts the real web backend against the fake /sys tree
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  and exercises the HTTP API, including hostile requests.  No root needed.
#      ./tests/test_ui.sh
# ============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
SRV_PID=""
trap '[[ -n $SRV_PID ]] && kill "$SRV_PID" 2>/dev/null; rm -rf "$T"' EXIT
# shellcheck source=tests/fixtures.sh
. "$ROOT/tests/fixtures.sh"

command -v curl >/dev/null    || { echo "curl is required"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \e[32mPASS\e[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \e[31mFAIL\e[0m %s\n' "$1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1   [$2]"; fi; }

# ---- fixture: pen drive, BadUSB composite, plain keyboard -------------------
mkdev 1-1 0781 5567 "4C530001" removable "$(devdesc 0781 5567) $(cfg 1 "$STORAGE_IF")" SanDisk "Cruzer Blade"
mkdev 1-2 1234 abcd "EVIL0001" removable "$(devdesc 1234 abcd) $(cfg 2 "$STORAGE_IF $KEYBOARD_IF")" Totally "Flash Drive"
mkdev 1-3 046d c31c "KBD123"   removable "$(devdesc 046d c31c) $(cfg 1 "$KEYBOARD_IF")" Logitech "USB Keyboard"
mkdev 1-4 dead beef 'x"<script>alert(1)</script>' removable "$(devdesc dead beef) $(cfg 1 "$STORAGE_IF")" '<img src=x onerror=alert(1)>' '<b>pwn</b>'
for b in 1-1 1-2 1-3 1-4; do "$GUARD" add "$(devpath $b)"; done

# ---- start the server ------------------------------------------------------
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
TOKEN="0123456789abcdef0123456789abcdef0123456789abcdef"
printf '%s\n' "$TOKEN" > "$T/ui.token"; chmod 600 "$T/ui.token"
export USBFW_UI_TOKEN_FILE="$T/ui.token" USBFW_BIN="$CLI"
python3 "$ROOT/ui/usbfw-ui.py" --port "$PORT" >"$T/server.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.1; done

URL="http://127.0.0.1:$PORT"
AUTH=(-H "Authorization: Bearer $TOKEN")
JSON=(-H "Content-Type: application/json")
code()  { curl -s -o /dev/null -w '%{http_code}' "$@"; }
body()  { curl -s "$@"; }
jq_()   { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

echo "== 1. static files & headers =="
check "GET / serves the dashboard"              '[[ $(code "$URL/") == 200 ]] && body "$URL/" | grep -q "usbfw"'
check "GET /app.js and /style.css served"       '[[ $(code "$URL/app.js") == 200 && $(code "$URL/style.css") == 200 ]]'
check "CSP header forbids inline scripts"       'curl -sI "$URL/" | grep -i "^content-security-policy:" | grep -q "script-src '"'"'self'"'"'"'
check "X-Frame-Options: DENY"                   'curl -sI "$URL/" | grep -qi "^x-frame-options: DENY"'
check "path traversal returns 404"              '[[ $(code --path-as-is "$URL/../etc/passwd") == 404 && $(code --path-as-is "$URL/%2e%2e/etc/passwd") == 404 ]]'
check "unknown static file returns 404"         '[[ $(code "$URL/ui.token") == 404 && $(code "$URL/usbfw-ui.py") == 404 ]]'

echo "== 2. authentication =="
check "state without token -> 401"              '[[ $(code "$URL/api/state") == 401 ]]'
check "state with wrong token -> 401"           '[[ $(code -H "Authorization: Bearer nope" "$URL/api/state") == 401 ]]'
check "state with token -> 200"                 '[[ $(code "${AUTH[@]}" "$URL/api/state") == 200 ]]'
check "POST without token -> 401 (and no effect)" '[[ $(code -X POST "${JSON[@]}" -d "{\"busid\":\"1-2\",\"force\":true}" "$URL/api/allow") == 401 && $(auth 1-2) == 0 ]]'
check "token in query string is NOT accepted"   '[[ $(code "$URL/api/state?token=$TOKEN") == 401 ]]'

echo "== 3. request-forgery defences =="
check "foreign Host header (DNS rebinding) -> 403" '[[ $(code -H "Host: evil.example:$PORT" "${AUTH[@]}" "$URL/api/state") == 403 ]]'
check "foreign Origin (cross-site) -> 403"      '[[ $(code -H "Origin: http://evil.example" "${AUTH[@]}" "$URL/api/state") == 403 ]]'
check "same-origin Origin accepted"             '[[ $(code -H "Origin: http://127.0.0.1:$PORT" "${AUTH[@]}" "$URL/api/state") == 200 ]]'
check "form-encoded POST -> 415"                '[[ $(code -X POST -H "Content-Type: application/x-www-form-urlencoded" "${AUTH[@]}" -d "busid=1-2" "$URL/api/block") == 415 ]]'
check "oversized body -> 413"                   '[[ $(head -c 9000 /dev/zero | tr "\0" "a" | code -X POST "${AUTH[@]}" "${JSON[@]}" --data-binary @- "$URL/api/block") == 413 ]]'
check "server refuses non-loopback bind"        '! python3 "$ROOT/ui/usbfw-ui.py" --bind 0.0.0.0 --port 1 >/dev/null 2>&1'

echo "== 4. /api/state content =="
S="$(body "${AUTH[@]}" "$URL/api/state")"
check "valid JSON with 4 devices"               '[[ $(echo "$S" | jq_ "len(d[\"devices\"])") == 4 ]]'
check "BadUSB composite flagged"                '[[ $(echo "$S" | jq_ "[x for x in d[\"devices\"] if x[\"busid\"]==\"1-2\"][0][\"badusb\"]") == True ]]'
check "BadUSB device is unauthorized"           '[[ $(echo "$S" | jq_ "[x for x in d[\"devices\"] if x[\"busid\"]==\"1-2\"][0][\"authorized\"]") == False ]]'
check "pen drive authorized"                    '[[ $(echo "$S" | jq_ "[x for x in d[\"devices\"] if x[\"busid\"]==\"1-1\"][0][\"authorized\"]") == True ]]'
check "hostile device strings are inert text (no raw < > \" in JSON values)" '! echo "$S" | grep -q "<script\|<img\|<b>"'
check "status block present"                    '[[ $(echo "$S" | jq_ "d[\"status\"][\"held\"]") == 2 ]]'
check "config block present"                    '[[ $(echo "$S" | jq_ "d[\"config\"][\"MODE\"]") == enforce ]]'

echo "== 5. actions =="
R="$(body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"busid":"1-2"}' "$URL/api/allow")"
check "allow BadUSB without force is refused"   '[[ $(echo "$R" | jq_ "d[\"ok\"]") == False && $(auth 1-2) == 0 ]]'
R="$(body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"busid":"1-2","force":true}' "$URL/api/allow")"
check "allow BadUSB with force succeeds"        '[[ $(echo "$R" | jq_ "d[\"ok\"]") == True && $(auth 1-2) == 1 ]]'
body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"busid":"1-2"}' "$URL/api/block" >/dev/null
check "block deauthorizes"                      '[[ $(auth 1-2) == 0 ]]'
body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"busid":"1-3","permanent":true}' "$URL/api/allow" >/dev/null
check "allow+permanent authorizes and whitelists" '[[ $(auth 1-3) == 1 ]] && grep -q "^046d:c31c|" "$USBFW_ETC/whitelist.conf"'
S="$(body "${AUTH[@]}" "$URL/api/state")"
check "state reflects whitelist (1 entry)"      '[[ $(echo "$S" | jq_ "len(d[\"whitelist\"])") == 1 ]]'
body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"n":1}' "$URL/api/whitelist/remove" >/dev/null
check "whitelist remove works"                  '! grep -q "^046d:c31c|" "$USBFW_ETC/whitelist.conf"'
body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"key":"HID_POLICY","value":"allow"}' "$URL/api/config" >/dev/null
check "config set writes usbfw.conf"            'grep -q "^HID_POLICY=allow" "$USBFW_ETC/usbfw.conf"'
S="$(body "${AUTH[@]}" "$URL/api/state")" #  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
check "state shows new config value"            '[[ $(echo "$S" | jq_ "d[\"config\"][\"HID_POLICY\"]") == allow ]]'
body -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"key":"MODE","value":"audit"}' "$URL/api/config" >/dev/null
check "switching MODE re-scans attached devices (audit authorizes all)" '[[ $(auth 1-2) == 1 && $(auth 1-3) == 1 ]]'
LOGJ="$(body "${AUTH[@]}" "$URL/api/log?n=50")"
check "/api/log returns parsed entries"         '[[ $(echo "$LOGJ" | jq_ "len(d[\"lines\"]) > 3") == True ]] && echo "$LOGJ" | grep -q "\"level\""'

echo "== 6. input validation (injection attempts) =="
for payload in '1-2; rm -rf /' '../../etc' '1-2 && id' '$(id)' '`id`' '1-2\nallow' ''; do
    r="$(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"busid\":\"$payload\"}" "$URL/api/block")"
    check "busid '${payload:0:14}' rejected (400)" '[[ $r == 400 ]]'
done
check "busid with wrong type rejected"          '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"busid\":[\"1-2\"]}" "$URL/api/block") == 400 ]]'
check "unknown config key rejected"             '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"key\":\"ALLOWED_FS\",\"value\":\"x\"}" "$URL/api/config") == 400 ]]'
check "bad config value rejected"               '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"key\":\"MODE\",\"value\":\"off\"}" "$URL/api/config") == 400 ]]'
check "bad whitelist index rejected"            '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"n\":\"1; id\"}" "$URL/api/whitelist/remove") == 400 ]]'
check "bad eject device name rejected"          '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{\"dev\":\"../../sda\"}" "$URL/api/eject") == 400 ]]'
check "invalid JSON rejected"                   '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{nope" "$URL/api/block") == 400 ]]'
check "unknown endpoint -> 404"                 '[[ $(code -X POST "${AUTH[@]}" "${JSON[@]}" -d "{}" "$URL/api/format-disk") == 404 ]]'
check "server survived all of the above"        'kill -0 "$SRV_PID" 2>/dev/null && [[ $(code "${AUTH[@]}" "$URL/api/state") == 200 ]]'

echo "== 7. CLI JSON interface =="
check "usbfw state --json is valid JSON"        '"$CLI" state --json | python3 -c "import sys,json; json.load(sys.stdin)"'
check "usbfw list --json is a JSON array"       '"$CLI" list --json | python3 -c "import sys,json; assert isinstance(json.load(sys.stdin), list)"'
cp "$USBFW_UI_TOKEN_FILE" "$USBFW_ETC/ui.token"
check "usbfw ui prints a URL with the token"    '"$CLI" ui | grep -q "http://127.0.0.1:8731/#token=$TOKEN"'
check "usbfw config set rejects bad value"      '! "$CLI" config set MODE yolo >/dev/null 2>&1'
check "usbfw config set rejects unknown key"    '! "$CLI" config set EVIL x >/dev/null 2>&1'

echo
if (( FAIL == 0 )); then printf '\e[32mALL %d UI TESTS PASSED\e[0m\n' "$PASS"; else printf '\e[31m%d FAILED\e[0m, %d passed\n' "$FAIL" "$PASS"; echo "--- server log ---"; cat "$T/server.log"; exit 1; fi
