"""Inspect the final MSI and test its OS gate without installing anything.

MsiOpenPackageEx(IGNOREMACHINESTATE) creates a restricted session which cannot
change machine state or execute DLL/EXE/script custom actions. The only action
this script explicitly executes is AppSearch, to read the OS registry value.
LaunchConditions and installation/custom-action sequences are never executed.

Usage: python tests/installer_smoke.py path/to/FocusGuard-Setup.msi [expected_version]
"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from pathlib import Path
import sys
import winreg


MSIHANDLE = wintypes.UINT  # MSI handles are 32-bit integers, including on x64.
SUCCESS = 0
MORE_DATA = 234
NO_MORE_ITEMS = 259
IGNORE_MACHINE_STATE = 1
UI_NONE = 2
BUILD_PROPERTY = "FG_WINDOWS_BUILD"
BUILD_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

msi = ctypes.WinDLL("msi", use_last_error=True)
ole = ctypes.WinDLL("ole32", use_last_error=True)


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


bind(ole, "CoInitializeEx", ctypes.c_long, ctypes.c_void_p, wintypes.DWORD)
bind(ole, "CoUninitialize", None)
bind(msi, "MsiSetInternalUI", wintypes.UINT, wintypes.UINT, ctypes.POINTER(wintypes.HWND))
bind(msi, "MsiOpenPackageExW", wintypes.UINT, wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(MSIHANDLE))
bind(msi, "MsiCloseHandle", wintypes.UINT, MSIHANDLE)
bind(msi, "MsiGetActiveDatabase", MSIHANDLE, MSIHANDLE)
bind(msi, "MsiDatabaseOpenViewW", wintypes.UINT, MSIHANDLE, wintypes.LPCWSTR, ctypes.POINTER(MSIHANDLE))
bind(msi, "MsiViewExecute", wintypes.UINT, MSIHANDLE, MSIHANDLE)
bind(msi, "MsiViewFetch", wintypes.UINT, MSIHANDLE, ctypes.POINTER(MSIHANDLE))
bind(msi, "MsiRecordGetStringW", wintypes.UINT, MSIHANDLE, wintypes.UINT, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
bind(msi, "MsiGetPropertyW", wintypes.UINT, MSIHANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
bind(msi, "MsiSetPropertyW", wintypes.UINT, MSIHANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR)
bind(msi, "MsiDoActionW", wintypes.UINT, MSIHANDLE, wintypes.LPCWSTR)
bind(msi, "MsiEvaluateConditionW", ctypes.c_int, MSIHANDLE, wintypes.LPCWSTR)
bind(msi, "MsiGetSummaryInformationW", wintypes.UINT, MSIHANDLE, wintypes.LPCWSTR, wintypes.UINT, ctypes.POINTER(MSIHANDLE))
bind(msi, "MsiSummaryInfoGetPropertyW", wintypes.UINT, MSIHANDLE, wintypes.UINT,
     ctypes.POINTER(wintypes.UINT), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(wintypes.FILETIME),
     wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def checked(code, operation):
    require(code == SUCCESS, f"{operation} failed with Windows Installer error {code}")


@contextmanager
def handle(value):
    require(value, "Windows Installer returned an invalid handle")
    try:
        yield value
    finally:
        msi.MsiCloseHandle(value)


def read_string(function, *arguments):
    length = wintypes.DWORD(0)
    result = function(*arguments, None, ctypes.byref(length))
    require(result in (SUCCESS, MORE_DATA), f"Cannot read MSI string: error {result}")
    buffer = ctypes.create_unicode_buffer(length.value + 1)
    length.value += 1
    checked(function(*arguments, buffer, ctypes.byref(length)), "Read MSI string")
    return buffer.value


def get_property(session, name):
    return read_string(msi.MsiGetPropertyW, session, name)


def set_property(session, name, value):
    checked(msi.MsiSetPropertyW(session, name, value), f"Set test property {name}")
    require(get_property(session, name) == value, f"MSI did not accept test property {name}={value!r}")


def query(database, sql, columns):
    view_id = MSIHANDLE()
    checked(msi.MsiDatabaseOpenViewW(database, sql, ctypes.byref(view_id)), "Open read-only MSI query")
    rows = []
    with handle(view_id.value) as view:
        checked(msi.MsiViewExecute(view, 0), "Execute read-only MSI query")
        while True:
            record_id = MSIHANDLE()
            result = msi.MsiViewFetch(view, ctypes.byref(record_id))
            if result == NO_MORE_ITEMS:
                break
            checked(result, "Fetch MSI query row")
            with handle(record_id.value) as record:
                rows.append(tuple(read_string(msi.MsiRecordGetStringW, record, index)
                                  for index in range(1, columns + 1)))
    return rows


def verify_metadata(database):
    tables = {name for (name,) in query(database, "SELECT `Name` FROM `_Tables`", 1)}
    required = {"AppSearch", "RegLocator", "Property", "LaunchCondition", "InstallUISequence", "InstallExecuteSequence"}
    require(required <= tables, f"Final MSI is missing required OS-detection tables: {sorted(required - tables)}")
    searches = query(database, "SELECT `Property`, `Signature_` FROM `AppSearch`", 2)
    signatures = [signature for prop, signature in searches if prop == BUILD_PROPERTY]
    require(len(signatures) == 1, "Final MSI must contain exactly one FG_WINDOWS_BUILD AppSearch")
    locators = query(database, "SELECT `Signature_`, `Root`, `Key`, `Name`, `Type` FROM `RegLocator`", 5)
    matches = [row for row in locators if row[0] == signatures[0]]
    require(len(matches) == 1, "OS AppSearch must reference exactly one registry locator")
    _, root, key, name, locator_type = matches[0]
    require(root == "2" and key.casefold() == BUILD_KEY.casefold() and name == "CurrentBuildNumber",
            "OS search must read HKLM Windows NT CurrentVersion CurrentBuildNumber")
    require(int(locator_type) == (2 | 16), "OS registry search must use raw value and native 64-bit registry (RegLocator.Type=18)")

    properties = dict(query(database, "SELECT `Property`, `Value` FROM `Property`", 2))
    test = 'Test' in properties.get('ProductName', '')
    files = {name.split('|')[-1] for (name,) in query(database, "SELECT `FileName` FROM `File`", 1)}
    require({'FocusGuardBrowserHost.exe', 'browser-native-host.json', 'browser-native-host-firefox.json', 'background.html', 'integrity.json',
             'manifest.json', 'background.js', 'policy.js', 'context.js', 'blocked.html', 'blocked.js',
             'popup.html', 'popup.js', 'style.css', 'icon16.png', 'icon48.png', 'icon128.png'} <= files,
            'MSI is missing browser companion or integrity assets')
    registry = query(database, "SELECT `Root`, `Key`, `Name`, `Value` FROM `Registry`", 4)
    host = 'com.focusguard.browser.test' if test else 'com.focusguard.browser'
    for browser in ('Google\\Chrome', 'Microsoft\\Edge'):
        require(any(root == '2' and key == f'SOFTWARE\\{browser}\\NativeMessagingHosts\\{host}' and
                    value == '[#NativeHostManifest]' for root, key, name, value in registry),
                f'Missing {browser} native host registration')
    require(any(root == '2' and key == f'SOFTWARE\\Mozilla\\NativeMessagingHosts\\{host}' and
                value == '[#FirefoxNativeHostManifest]' for root, key, name, value in registry),
            'Missing Mozilla/LibreWolf native host registration')
    require(any(key.endswith('\\CurrentVersion\\Run') and value == '"[#MainExe]" --startup'
                for root, key, name, value in registry), 'Desktop startup must use --startup preferences')
    shortcut_properties = query(database, "SELECT `PropertyKey`, `PropVariantValue` FROM `MsiShortcutProperty`", 2)
    require(('System.AppUserModel.ID', 'FocusGuard.Desktop.Test' if test else 'FocusGuard.Desktop') in shortcut_properties,
            'Start-menu shortcut is missing the correct toast identity')
    require(BUILD_PROPERTY in properties.get("SecureCustomProperties", "").split(";"),
            "FG_WINDOWS_BUILD must be a secure public property")
    for sequence in ("InstallUISequence", "InstallExecuteSequence"):
        actions = dict(query(database, f"SELECT `Action`, `Sequence` FROM `{sequence}`", 2))
        require("AppSearch" in actions and "LaunchConditions" in actions and
                int(actions["AppSearch"]) < int(actions["LaunchConditions"]),
                f"{sequence} must search the registry before evaluating launch conditions")

    summary_id = MSIHANDLE()
    checked(msi.MsiGetSummaryInformationW(database, None, 0, ctypes.byref(summary_id)), "Read MSI summary")
    with handle(summary_id.value) as summary:
        kind = wintypes.UINT()
        number = ctypes.c_int()
        timestamp = wintypes.FILETIME()
        template = read_string(msi.MsiSummaryInfoGetPropertyW, summary, 7,
                               ctypes.byref(kind), ctypes.byref(number), ctypes.byref(timestamp))
        require(template.split(";", 1)[0].casefold() == "x64", f"MSI must target x64, found {template!r}")

    conditions = query(database, "SELECT `Condition`, `Description` FROM `LaunchCondition`", 2)
    os_conditions = [(condition, message) for condition, message in conditions if BUILD_PROPERTY in condition]
    require(len(os_conditions) == 1, "Final MSI must use FG_WINDOWS_BUILD in exactly one launch condition")
    require(all("WindowsBuild" not in condition for condition, _ in conditions),
            "Final MSI must not gate installation using compatibility-sensitive WindowsBuild")
    return os_conditions[0][0]


def run(msi_path, expected_version=None):
    initialized = ole.CoInitializeEx(None, 2)
    require(initialized in (0, 1), f"Cannot initialize COM: HRESULT {initialized:#x}")
    previous_ui = msi.MsiSetInternalUI(UI_NONE, None)
    try:
        session_id = MSIHANDLE()
        checked(msi.MsiOpenPackageExW(str(msi_path), IGNORE_MACHINE_STATE, ctypes.byref(session_id)),
                "Open restricted MSI session")
        with handle(session_id.value) as session:
            version = get_property(session, "ProductVersion")
            if expected_version is not None:
                require(version == expected_version, f"MSI ProductVersion is {version!r}, expected {expected_version!r}")
            print(f"ProductVersion: {version}", flush=True)
            with handle(msi.MsiGetActiveDatabase(session)) as database:
                condition = verify_metadata(database)
            print(f"MSI: {msi_path.name}\nAuthored OS condition: {condition}", flush=True)

            # This is the ONLY action executed. Never run INSTALL, LaunchConditions,
            # a sequence, or any custom action from this package.
            checked(msi.MsiDoActionW(session, "AppSearch"), "Read OS registry with AppSearch")
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, BUILD_KEY, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                actual_build, registry_type = winreg.QueryValueEx(key, "CurrentBuildNumber")
            require(registry_type == winreg.REG_SZ, "CurrentBuildNumber must be a REG_SZ value")
            require(get_property(session, BUILD_PROPERTY) == actual_build,
                    "Actual MSI AppSearch result does not match the native OS registry")
            actual_arch = get_property(session, "VersionNT64")
            print(f"Detected: registry={actual_build}, MSI search={get_property(session, BUILD_PROPERTY)}, "
                  f"legacy WindowsBuild={get_property(session, 'WindowsBuild')}, VersionNT64={actual_arch}", flush=True)

            def expect(label, expected):
                result = msi.MsiEvaluateConditionW(session, condition)
                require(result in (0, 1), f"{label}: authored condition returned invalid result {result}")
                require(bool(result) == expected, f"{label}: expected {expected}, got {bool(result)}")
                print(f"PASS: {label}", flush=True)

            set_property(session, "Installed", "")
            expect("actual machine registry lookup", bool(actual_arch) and int(actual_build) >= 18362)
            # Simulate a version-compatibility host while preserving the real-build property.
            set_property(session, "VersionNT64", "603")
            set_property(session, "WindowsBuild", "9600")
            for build, expected in (("18361", False), ("18362", True), ("19045", True),
                                    ("22631", True), ("99999", True), ("100000", True),
                                    ("", False), ("not-a-build", False), ("19045.5371", False)):
                set_property(session, BUILD_PROPERTY, build)
                expect(f"build {build!r} with legacy WindowsBuild=9600", expected)
            set_property(session, BUILD_PROPERTY, "19045")
            set_property(session, "VersionNT64", "")
            expect("32-bit Windows is rejected", False)
            set_property(session, "Installed", "1")
            set_property(session, BUILD_PROPERTY, "")
            expect("maintenance/uninstall is exempt from the OS gate", True)
            print("PASS: final MSI metadata and OS launch-condition regression checks; no installation performed", flush=True)
    finally:
        msi.MsiSetInternalUI(previous_ui, None)
        ole.CoUninitialize()


if __name__ == "__main__":
    try:
        require(len(sys.argv) in (2, 3), "Usage: installer_smoke.py path/to/FocusGuard-Setup.msi [expected_version]")
        package = Path(sys.argv[1]).resolve(strict=True)
        require(package.suffix.lower() == ".msi", "Expected an MSI file")
        run(package, *sys.argv[2:])
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        sys.exit(1)
