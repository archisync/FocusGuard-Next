"""Exercise native-message framing and reject commands before any service access."""
import json
import struct
import subprocess
import sys

executable, variant, identifier = sys.argv[1:4]
origin = f"chrome-extension://{identifier}/"
flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0

def run(payload, caller=origin):
    arguments = caller if isinstance(caller, list) else [caller]
    return subprocess.run([executable, *arguments], input=payload, capture_output=True, timeout=10, creationflags=flags)

def frame(value):
    encoded = json.dumps(value, ensure_ascii=False).encode("utf-8")
    return struct.pack("<I", len(encoded)) + encoded

def replies(data):
    result = []
    while data:
        assert len(data) >= 4, "Missing message header"
        length, = struct.unpack("<I", data[:4])
        assert 0 < length < 1024 * 1024 and len(data) >= length + 4, "Invalid reply size"
        result.append(json.loads(data[4:4+length]))
        data = data[4+length:]
    return result

blocked = [
    {"id": 1, "command": "settings.save", "args": {"values": {"web.blocking_enabled": "false"}}},
    {"id": 2, "command": "website.check", "args": {"host": "https://example.com/private?secret=1"}},
    {"id": 3, "command": "website.blocked", "args": {"host": "example.com", "attempt_id": "bad identifier"}},
    {"id": 4, "command": "export.backup", "args": {"password": "must not reach service"}},
    {"id": 5, "command": "网站", "args": {}},
    {"command": "browser.snapshot"},
    {"id": 6, "command": "browser.heartbeat", "args": {"private_allowed": "true", "instance_id": "abc"}},
    {"id": 7, "command": "browser.heartbeat", "args": {"private_allowed": True, "instance_id": "invalid instance"}},
    {"id": 8, "command": "web.presentation.save", "args": {}},
    {"id": 9, "command": "web.presentation.save", "args": {"message": True}},
    {"id": 10, "command": "web.presentation.save", "args": {"message": "x" * 1001}},
    {"id": 11, "command": "web.presentation.save", "args": {"message": "x\u0000y"}},
    {"id": 12, "command": "web.presentation.save", "args": {"message": "\U0001f499" * 501}},
    # Browser rule/profile actions validate locally and never forward other commands.
    {"id": 13, "command": "browser.rule.add", "args": {"profile_id": 1, "list": "blocklist", "match": "regex", "value": ".*"}},
    {"id": 14, "command": "browser.rule.add", "args": {"profile_id": 1, "list": "blocklist", "match": "exact", "value": "a.com/path"}},
    {"id": 15, "command": "browser.rule.add", "args": {"profile_id": "1", "list": "blocklist", "match": "exact", "value": "a.com"}},
    {"id": 16, "command": "browser.rule.add", "args": {"profile_id": 1, "list": "override", "match": "exact", "value": "a.com"}},
    {"id": 17, "command": "browser.rule.remove", "args": {"rule_id": 0}},
    {"id": 18, "command": "browser.profile.activate", "args": {"profile_id": -4}},
    {"id": 19, "command": "browser.profile.create", "args": {"name": ""}},
    {"id": 20, "command": "browser.profile.create", "args": {"name": "x" * 65}},
    {"id": 21, "command": "profile.activate", "args": {"id": 1, "active": False}},
    {"id": 22, "command": "rule.delete", "args": {"target": "app", "id": 1}},
]
result = run(b"".join(frame(request) for request in blocked))
assert result.returncode == 0, result.stderr
answers = replies(result.stdout)
assert len(answers) == len(blocked)
assert all(answer.get("ok") is False and answer.get("error") for answer in answers)
assert [answer["id"] for answer in answers[:5]] == [1, 2, 3, 4, 5]
assert run(frame(blocked[0]), "chrome-extension://untrusted/").returncode != 0
addon = "focusguard-test@focusguard.local" if variant == "test" else "focusguardmain@focusguard.local"
firefox = run(frame(blocked[0]), [r"C:\FocusGuard\firefox-host.json", addon])
assert firefox.returncode == 0 and replies(firefox.stdout)[0]["ok"] is False
retired_addon = "focusguard@focusguard.local"
assert run(frame(blocked[0]), [r"C:\FocusGuard\firefox-host.json", retired_addon]).returncode != 0
assert run(frame(blocked[0]), [r"C:\FocusGuard\firefox-host.json", "untrusted@example.com"]).returncode != 0
assert run(struct.pack("<I", 16385)).returncode != 0
assert run(struct.pack("<I", 0)).returncode != 0
print("Native browser host framing, origin and command isolation checks passed.")
