"""Validate packaged browser assets and integrity hashes without running the app."""
import base64
import ctypes
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve(strict=True)
if len(sys.argv) > 2:
    # Verify the built PE resource, not just the configured C++ version string.
    # Incremental RC builds previously retained an older file version.
    version_api = ctypes.WinDLL('version', use_last_error=True)
    version_api.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
    version_api.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
    version_api.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    version_api.VerQueryValueW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint32)]
    executable = str(root / 'FocusGuard.exe')
    size = version_api.GetFileVersionInfoSizeW(executable, None)
    assert size, 'Desktop executable has no Windows version resource'
    data = ctypes.create_string_buffer(size)
    assert version_api.GetFileVersionInfoW(executable, 0, size, data)
    pointer, length = ctypes.c_void_p(), ctypes.c_uint32()
    assert version_api.VerQueryValueW(data, '\\', ctypes.byref(pointer), ctypes.byref(length))
    assert length.value >= 52
    fixed = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
    assert fixed[0] == 0xFEEF04BD
    actual = [fixed[2] >> 16, fixed[2] & 65535, fixed[3] >> 16, fixed[3] & 65535]
    expected = [int(part) for part in sys.argv[2].split('.')]
    expected += [0] * (4 - len(expected))
    assert actual == expected, f'Windows file version {actual} differs from configured version {expected}'
    print(f'PASS: desktop Windows file version {sys.argv[2]}')
manifest = json.loads((root / 'integrity.json').read_text(encoding='utf-8'))
required = {
    'FocusGuard.exe', 'FocusGuardSvc.exe', 'FocusGuardWatchdog.exe',
    'FocusGuardHelper.exe', 'FocusGuardProxy.exe', 'FocusGuardBrowserHost.exe',
    'browser-native-host.json', 'browser-native-host-firefox.json',
    'browser-extension/context.js',
}
assert required <= manifest.keys(), 'Integrity manifest is missing shipped programs'
for name, expected in manifest.items():
    path = (root / name).resolve(strict=True)
    assert path.is_relative_to(root), 'Integrity path escaped build directory'
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, f'Hash mismatch: {name}'

extension = json.loads((root / 'browser-extension/manifest.json').read_text(encoding='utf-8'))
assert extension['incognito'] == 'split', 'Private tabs must be able to load the packaged block page'
key_hash = hashlib.sha256(base64.b64decode(extension['key'])).hexdigest()[:32]
identifier = ''.join(chr(ord('a') + int(nibble, 16)) for nibble in key_hash)
test = extension['name'].endswith(' - Test')
expected_id = sys.argv[3] if len(sys.argv) > 3 else identifier
store_id = sys.argv[4] if len(sys.argv) > 4 else ''
assert identifier == expected_id, f'Manifest key gives {identifier}, CMake expects {expected_id}'
host = json.loads((root / 'browser-native-host.json').read_text(encoding='utf-8'))
assert host['name'] == ('com.focusguard.browser.test' if test else 'com.focusguard.browser')
assert host['allowed_origins'] == [f'chrome-extension://{identifier}/'] + ([f'chrome-extension://{store_id}/'] if store_id else [])
assert host['path'] == 'FocusGuardBrowserHost.exe' and host['type'] == 'stdio'
for relative in [extension['background']['service_worker'], extension['action']['default_popup'], *extension['icons'].values()]:
    assert (root / 'browser-extension' / relative).is_file(), f'Missing extension asset: {relative}'
for group in extension['web_accessible_resources']:
    for relative in group['resources']:
        assert (root / 'browser-extension' / relative).is_file(), f'Missing block-page asset: {relative}'
print(f'PASS: {len(manifest)} shipped hashes, companion ID, native-host registration and referenced assets')
firefox = json.loads((root / 'browser-extension-firefox/manifest.json').read_text(encoding='utf-8'))
firefox_id = 'focusguard-test@focusguard.local' if test else 'focusguardmain@focusguard.local'
assert firefox['manifest_version'] == 2 and firefox['browser_specific_settings']['gecko']['id'] == firefox_id
firefox_host = json.loads((root / 'browser-native-host-firefox.json').read_text(encoding='utf-8'))
assert firefox_host['allowed_extensions'] == [firefox_id]
assert firefox_host['path'] == 'FocusGuardBrowserHost.exe' and firefox_host['name'] == host['name']
assert (root / 'browser-extension-firefox/background.html').is_file()
assert (root / 'browser-extension-firefox/policy.js').read_bytes() == (root / 'browser-extension/policy.js').read_bytes()
for relative in [*firefox['icons'].values(), *firefox['web_accessible_resources']]:
    assert (root / 'browser-extension-firefox' / relative).is_file(), f'Missing Firefox asset: {relative}'
print('PASS: Firefox identity, native registration, shared matcher and required assets')
# Every build stamps its version into both companions, including the spare
# manifest of the other variant, so browser and app versions always agree.
for relative in ['browser-extension/manifest.json', 'browser-extension/manifest.test.json',
                 'browser-extension-firefox/manifest.json', 'browser-extension-firefox/manifest.test.json']:
    stamped = json.loads((root / relative).read_text(encoding='utf-8'))['version']
    assert stamped == sys.argv[2], f'{relative} version {stamped} differs from build version {sys.argv[2]}'
print(f'PASS: both browser companions carry version {sys.argv[2]}')
