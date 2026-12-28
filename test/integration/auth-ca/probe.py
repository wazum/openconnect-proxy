import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

server = subprocess.Popen(
    ["openssl", "s_server", "-accept", "8443", "-www",
     "-cert", "/certs/server.crt", "-key", "/certs/server.key"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
time.sleep(1)

try:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        browser.new_context().new_page().goto("https://localhost:8443/", timeout=10000)
        browser.close()
except Exception as error:
    print(str(error).splitlines()[0], file=sys.stderr)
    sys.exit(1)
finally:
    server.kill()
