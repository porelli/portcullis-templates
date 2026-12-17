"""DIAGNOSTIC (not for main): drive a browser against Traefik (wsrepro/traefik).

usage: client2.py <chrome|chromium|firefox|webkit> <h2|h3|h3alt> <scenario>

h2 = no QUIC; h3 = QUIC forced on every host (Chrome flag); h3alt = QUIC on,
learned from Traefik's Alt-Svc during one warm-up visit to
https://a.repro.test:8443/warm (the realistic path).
Firefox uses the profile in $FF_PROFILE (CA trusted, optionally a client
certificate with security.default_personal_cert = Select Automatically).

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
A fresh profile per run (h3alt: warm-up session, then a relaunch on it). One RESULT line per page: HTTP status of the
navigation (or the error) and the page title (the WebSocket's outcome)."""
import os
import shutil
import sys
import tempfile
import time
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


def launch(p, profile):
    if browser in ("chrome", "chromium"):
        if proto == "h3":
            args = ["--enable-quic",
                    "--origin-to-force-quic-on=" + ",".join(f"{h}.repro.test:8443" for h in HOSTS)]
        elif proto == "h3alt":
            args = ["--enable-quic"]
        else:
            args = ["--disable-quic"]
        return p.chromium.launch_persistent_context(profile, channel=browser, headless=True, args=args)
    if browser == "firefox":
        prefs = {"network.http.http3.enable": proto != "h2",
                 "security.default_personal_cert": "Select Automatically"}
        if proto == "h3":
            prefs["network.http.http3.alt-svc-mapping-for-testing"] = ",".join(
                f"{h}.repro.test;h3=:8443" for h in HOSTS)
        return p.firefox.launch_persistent_context(profile, headless=True, firefox_user_prefs=prefs)
    return p.webkit.launch_persistent_context(profile, headless=True, ignore_https_errors=True)


profile = tempfile.mkdtemp(prefix="pw-")
os.rmdir(profile)
if browser == "firefox":
    shutil.copytree(os.environ["FF_PROFILE"], profile)
else:
    os.mkdir(profile)

with sync_playwright() as p:
    if proto == "h3alt":
        # A returning user: Alt-Svc learned in an earlier session (kept on
        # disk), no certificate decision (kept in memory only).
        ctx = launch(p, profile)
        page = ctx.new_page()
        page.goto("https://a.repro.test:8443/warm")
        time.sleep(2)
        ctx.close()
        print("WARMED", flush=True)
    ctx = launch(p, profile)
    print(f"VERSION {browser} {ctx.browser.version if ctx.browser else ''}", flush=True)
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
    ctx.close()
