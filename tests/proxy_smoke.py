"""Exercise the actual loopback preview executable without installing services."""
from pathlib import Path
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

executable = Path(sys.argv[1]).resolve()
default_port = int(sys.argv[2])
for arguments in (
    ["--preview-port"], ["--preview-port", "1023"],
    ["--preview-port", "65536"], ["--preview-port", "-1"],
    ["--preview-port", "1234junk"], ["--preview-port", ""],
    ["--preview-port", "99999999999999999999999999"],
    ["--preview-port", "1234", "extra"], ["--unknown", "1234"],
):
    invalid = subprocess.run(
        [str(executable), *arguments], creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=3, check=False,
    )
    assert invalid.returncode == 64, (arguments, invalid.returncode)

# The user's installed preview may already own the variant's normal port. Select
# a temporary loopback port immediately before launch and stop only our child.
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]

base = f"http://127.0.0.1:{port}"
process = subprocess.Popen(
    [str(executable), "--preview-port", str(port)],
    creationflags=subprocess.CREATE_NO_WINDOW,
)
try:
    time.sleep(0.5)
    if process.poll() is not None:
        raise RuntimeError(f"Preview exited ({process.returncode}); its test port may already be in use.")
    health = json.load(urllib.request.urlopen(base + "/health", timeout=5))
    assert health["ok"] and health["http"] and health["https"] is False
    assert health["port"] == port
    page = urllib.request.urlopen(
        base + "/blocked?domain=%3Cscript%3Ealert(1)%3C%2Fscript%3E", timeout=10
    ).read().decode()
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "LOCAL PREVIEW" in page
    assert ("TEST BUILD" in page) == (default_port == 8977)

    def rejected(request, code):
        try:
            urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            assert error.code == code
        else:
            raise AssertionError("Request should have been rejected")

    rejected(base + "/missing", 404)
    rejected(urllib.request.Request(base + "/health", headers={"Host": "attacker.example"}), 400)
    wrong_port = port + 1 if port < 65535 else port - 1
    rejected(urllib.request.Request(base + "/health", headers={"Host": f"127.0.0.1:{wrong_port}"}), 400)
    rejected(urllib.request.Request(base + "/override", data=b"{}"), 400)
    assert json.load(urllib.request.urlopen(base + "/health", timeout=5))["ok"]
    print("PASS: isolated listener, CLI validation, health, branding, HTML escaping, Host validation, route and method rejection")
finally:
    # Only the exact child launched by this test is stopped.
    process.terminate()
    process.wait(timeout=5)
