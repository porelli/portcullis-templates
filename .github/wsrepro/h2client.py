"""DIAGNOSTIC (not for main): drive Chrome against h2server.go.

usage: h2client.py <channel: chrome|chromium> <scenario: same|cross|pooled>

same   — page on a.repro.test opens wss://a.repro.test/ws
cross  — page on a.repro.test opens wss://b.repro.test/ws (no page on b first)
pooled — page on a.repro.test, then the page on b.repro.test (Chrome may carry
         it on a's HTTP/2 connection), which opens wss://b.repro.test/ws
Prints one RESULT line per page; the server log shows which TLS connection
carried each request and whether a client certificate came with it.
A fresh browser per run: nothing cached from an earlier scenario."""
import sys
from playwright.sync_api import sync_playwright

channel, scenario = sys.argv[1], sys.argv[2]
A = "https://a.repro.test:8443/"
B = "https://b.repro.test:8443/"


def visit(page, url):
    page.goto(url)
    try:
        page.wait_for_function("document.title !== 'loading'", timeout=10000)
    except Exception:  # noqa: BLE001
        pass
    print(f"RESULT {channel} {scenario} {url} -> {page.title()}", flush=True)


with sync_playwright() as p:
    b = p.chromium.launch(
        channel=channel,
        headless=True,
        args=["--host-resolver-rules=MAP *.repro.test 127.0.0.1"],
    )
    print(f"VERSION {channel} {b.version}", flush=True)
    page = b.new_page()
    if scenario == "same":
        visit(page, A)
    elif scenario == "cross":
        visit(page, A + "?ws=b.repro.test:8443")
    elif scenario == "pooled":
        visit(page, A)
        visit(page, B)
    b.close()
