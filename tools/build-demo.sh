#!/usr/bin/env bash
# ============================================================================
#  tools/build-demo.sh - bundle the dashboard into ONE standalone HTML file
#  that runs in demo mode (mock data, no backend, no root).  Handy for
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
#  screenshots in the report and for presenting the UI on any machine.
#
#      ./tools/build-demo.sh [output.html]        default: usbfw-dashboard-demo.html
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-usbfw-dashboard-demo.html}"

python3 - "$ROOT/ui" "$OUT" <<'PY'
import sys, re, pathlib
ui, out = pathlib.Path(sys.argv[1]), sys.argv[2]
html = (ui / "index.html").read_text()
css  = (ui / "style.css").read_text()
js   = (ui / "app.js").read_text().replace("</script", "<\\/script")
html = html.replace('<link rel="stylesheet" href="style.css">', "<style>\n" + css + "\n</style>")
html = html.replace('<script src="app.js"></script>',
                    "<script>window.__USBFW_DEMO__ = true;</script>\n<script>\n" + js + "\n</script>")
assert "href=\"style.css\"" not in html and "src=\"app.js\"" not in html
pathlib.Path(out).write_text(html)
print(f"wrote {out} ({len(html)//1024} KiB) - open it in any browser")
PY
#  Copyright (c) 2026 [Md. Abir Hossain Noyon]. All Rights Reserved.
