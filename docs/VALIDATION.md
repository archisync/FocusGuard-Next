# Local validation - 18 September 2026

FocusGuard 1.1.2 was built in Release mode for Windows x64 using LLVM-MinGW. Both final variants passed all 12 CTest groups. JavaScript checks used Node.js 24.21.0. These are local results; no remote GitHub Actions run or published release is claimed.

| Check | Test variant | Production variant |
|---|---|---|
| Chromium companion and page/popup behavior | 22 tests passed | 22 tests passed |
| Split browser context identity and permit ownership | 6 tests passed | 6 tests passed |
| Shared website allow-only decisions | 7 tests passed | 7 tests passed |
| Firefox companion | 2 tests passed | 2 tests passed |
| Core rules, schedules, persistence, locks and statistics | 717 checks passed | 720 checks passed |
| Automatic backups | 49 checks passed | 49 checks passed |
| Browser policy planner, ownership journals and trusted app exemptions | 291 checks passed | 291 checks passed |
| Browser guard with synthetic processes and time | 276 checks passed | 276 checks passed |
| Hidden native UI controls | 2557 checks passed | 2551 checks passed |
| Native browser host framing and isolation | Passed | Passed |
| Shipped assets, Windows file version and 34 integrity hashes | Passed | Passed |
| Isolated local HTTP preview | Passed | Passed |
| WiX 4.0.6 MSI build | Passed | Passed |
| Final MSI metadata and OS condition | Passed | Passed |

## Allow-only and process safety

The core and companion tests cover independent website/app allow-only lists, empty/disabled lists, inactive profiles, matching boundaries, same-profile allow priority and intersections across active profiles. They retain Hard/Locked override rejection, schedules, timer persistence and uninstall authorization outside Hard Mode.

Planner tests cover representable HTTP/HTTPS default denial, exact/domain intersections, complex-rule fallback and preservation of independent administrator policies. When FocusGuard cannot install its allow regions without relaxing an external blocklist, it also avoids installing a universal denial that would make all its permitted sites unreachable. Periodic refresh rechecks external policy presence. Tests exercise the pure planner without changing registry or hosts.

App safety checks verify the six FocusGuard programs in their own installation directory, essential Windows executables including consent/msiexec and Defender paths. Matching filenames in Downloads, sibling directories, dot paths and unrelated Windows programs do not receive exemptions. These are path-decision tests; no process termination was tested on the user's machine.

Chromium tests cover known supporting-host preloading through the full active-policy decision and concurrent resource requests sharing one permit. Unlisted subdomains and wildcard/regex-only supporting hosts can still lose their first embedded request while a permit is prepared. See the [browser guide](wiki/Browser.md) for the explicit-host workaround and enforcement limits.

## Browser lifecycle and private windows

The reported Chrome Beta log identified an unused saved `Profile 1` while the SYSTEM service was still running. The guard now checks loaded Chrome-family profiles using verified browser-family open-file paths rather than treating every saved profile as open. Synthetic tests cover loaded-profile selection, missing/private-disabled companions, allow-only protection and fail-closed handling of unverifiable profiles. Closing the desktop does not stop the installed service. End-to-end installed service/guard compliance after UI exit still needs a disposable VM check.

Split-context unit tests verify a shared profile UUID, regular-context ownership of shared dynamic rules, separate session-permit ranges, policy updates received by an offline private worker and recovery when its peer invalidates a cached permit. Private startup waits for the regular profile identity instead of registering a second guard instance. MV3 modules are also checked for synchronous evaluation without top-level await.

The actual companion ran in Chrome Beta 155.0.8059.5 and Edge 153.0.4234.32 using pinned puppeteer-core 25.10.0 and disposable profiles. In each browser:

- Four regular root/path/subdomain visits showed the FocusGuard page and submitted block reports.
- Two genuine Incognito/InPrivate window cycles covered four private visits with the FocusGuard page and custom message.
- Private visits generated no block-history reports.
- Probes confirmed shared dynamic/session rule stores across contexts.
- Popup message edits and cached blocking while the mock native port was offline passed.

The runtime harness replaces only the native port in a disposable extension copy. It uses a fixture-only runtime message to inspect the private worker because direct CDP inspection of a stale private worker target timed out. No installed native registration, profile, machine policy or service was changed. These tests establish companion behavior rather than installed service connectivity, managed-policy refresh or database ingestion. Tested source companion files were verified byte-for-byte against both final build directories.

Hidden UI tests exercise real COMCTL controls without RPC, tray or installed-app interaction. They retain coverage for repeated settings changes, both list viewports, selection/horizontal scroll, countdown updates, modal rebuild deferral and Hard/Locked button states.

## Packaging

Both 1.1.2 MSIs built successfully. Browser assets retain one file per component, including the new context module, so the WIX0367 fix remains intact. Resource compilation now explicitly depends on the configured version header; both desktop executables report Windows file version 1.1.2 after an incremental rebuild.

Installer checks used restricted Windows Installer sessions and executed only AppSearch. Actual Windows build 19045 was accepted. Simulated minimum/newer builds, compatibility-era WindowsBuild values, invalid values, 32-bit rejection and maintenance exemption passed. Nothing was installed and upgrade/removal custom actions were not executed.

The first test-variant preview check found port 8977 already occupied by an installed preview. The smoke test now launches its own loopback listener on a temporary port and stops only that child. CLI validation, Host/port rejection, HTML escaping and routing passed without stopping the installed preview.

Mozilla web-ext 10.6.0 validated both refreshed Firefox packages with zero errors and zero notices. Each has one Android minimum-version warning for its data-permission declaration; FocusGuard targets Windows desktop browsers. Both unsigned XPIs and signing-source directories carry version 1.1.2 and the trademark-free FocusGuard Browser Companion name. Archive contents match their signing sources. No signing request was submitted during this work.

Final artifacts are in `build-sky-prod` and `build-sky-test`: the matching MSI, six programs, companion directories, native manifests, integrity manifest and refreshed Firefox signing source/unsigned XPI. CTest results are in `test-results.xml` and `Testing/Temporary/LastTest.log`. Versioned build, MSI validation and Firefox lint logs are beside the artifacts. Browser runtime reports are `build-sky-test/browser-beta-private-1.1.2.log` and `browser-edge-private-1.1.2.log`.

## Remaining installed verification

Live service recovery, installation/upgrade/uninstall, actual file rename/delete attempts, notifications and the complete browser/VPN matrix still need a disposable Windows VM. No user's browser was terminated and no enforcement policy was activated during these checks.

Removal outside Hard Mode requires the matching service to be reachable so it can verify the state and release protection. An unavailable service is not treated as proof that Hard Mode is inactive. User-mode protection does not establish resistance against arbitrary administrator/debug privileges, kernel changes or offline access.

Earlier automatic approval review blocked cleanup of two interrupted temporary browser profiles, `run-ofLQAs` and `run-Ti37sm`, under `.tools/chromium-runtime-runs`. They remain untouched. Subsequent runtime checks cleaned only their own verified temporary directories.
