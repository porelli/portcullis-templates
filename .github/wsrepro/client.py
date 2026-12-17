"""Open https://localhost:8443/ then a wss:// WebSocket from the page.
argv[1]: "shell" (chrome-headless-shell, Playwright's default headless) or
"chromium" (channel=chromium: the full browser in new headless mode)."""
import sys
from playwright.sync_api import sync_playwright

mode = sys.argv[1]
ignore = len(sys.argv) > 2 and sys.argv[2] == "ignore"
with sync_playwright() as pw:
    kw = {"channel": "chromium"} if mode == "chromium" else {}
    b = pw.chromium.launch(**kw)
    ctx = b.new_context(ignore_https_errors=ignore)
    p = ctx.new_page()
    p.goto("https://localhost:8443/")
    r = p.evaluate("""() => new Promise(res => {
      const ws = new WebSocket('wss://localhost:8443/ws');
      ws.onmessage = e => res('message: ' + e.data);
      ws.onerror = () => res('error');
      setTimeout(() => res('timeout'), 5000);
    })""")
    print(b.version, mode, "ignore" if ignore else "nss", "->", r, flush=True)
    b.close()
