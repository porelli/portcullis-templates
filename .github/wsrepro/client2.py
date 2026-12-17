"""DIAGNOSTIC (not for main): drive a browser against Traefik (wsrepro/traefik).

usage: client2.py <chrome|chromium|firefox|webkit> <h2|h3> <scenario>

Hosts (all on 127.0.0.1:8443 via /etc/hosts, one *.repro.test certificate):
  a, b = TLS option default (optional client certificate)
  p    = public (no client certificate request)
  r    = protected (client certificate required)
Scenarios (each page's script opens a WebSocket to its own host unless noted):
  same          a
  cross         a, WebSocket to b (b never visited)
  pooled        a, then b
  to-public     a, then p     (different TLS option name: Traefik 421s a reused connection)
  from-public   p, then a
  to-protected  a, then r
A fresh browser per run. One RESULT line per page: HTTP status of the
navigation (or the error) and the page title (the WebSocket's outcome)."""
import sys
from playwright.sync_api import sync_playwright

browser, proto, scenario = sys.argv[1:4]
HOSTS = ["a", "b", "p", "r"]
U = {h: f"https://{h}.repro.test:8443/" for h in HOSTS}
STEPS = {
    "same": [U["a"]],
    "cross": [U["a"] + "?ws=b.repro.test:8443"],
    "pooled": [U["a"], U["b"]],
    "to-public": [U["a"], U["p"]],
    "from-public": [U["p"], U["a"]],
    "to-protected": [U["a"], U["r"]],
}[scenario]


def launch(p):
    if browser in ("chrome", "chromium"):
        args = []
        if proto == "h3":
            args += ["--enable-quic",
                     "--origin-to-force-quic-on=" + ",".join(f"{h}.repro.test:8443" for h in HOSTS)]
        else:
            args += ["--disable-quic"]
        b = p.chromium.launch(channel=browser, headless=True, args=args)
        return b, b.new_context()
    if browser == "firefox":
        prefs = {"network.http.http3.enable": proto == "h3"}
        if proto == "h3":
            prefs["network.http.http3.alt-svc-mapping-for-testing"] = ",".join(
                f"{h}.repro.test;h3=:8443" for h in HOSTS)
        b = p.firefox.launch(headless=True, firefox_user_prefs=prefs)
        return b, b.new_context(ignore_https_errors=True)
    b = p.webkit.launch(headless=True)
    return b, b.new_context(ignore_https_errors=True)


with sync_playwright() as p:
    b, ctx = launch(p)
    print(f"VERSION {browser} {b.version}", flush=True)
    page = ctx.new_page()
    for url in STEPS:
        status = "?"
        try:
            r = page.goto(url, timeout=15000)
            status = str(r.status) if r else "none"
            try:
                page.wait_for_function("document.title !== 'loading'", timeout=10000)
            except Exception:  # noqa: BLE001
                pass
            title = page.title()
        except Exception as e:  # noqa: BLE001
            status = "error:" + str(e).splitlines()[0][:120]
            title = "-"
        print(f"RESULT {browser} {proto} {scenario} {url} -> status={status} title={title}", flush=True)
    b.close()
