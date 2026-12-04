# Implementation and verification

This page summarizes the architecture and how it is verified. Design constraints include sky-blue branding, native Win32 code without UI frameworks, Node.js 24 for companion tests, no pause/override in lock modes and required browser companions with private access. The [repository wiki](wiki/Home.md) describes current behavior.

## Implemented architecture

| Area | Behavior |
|---|---|
| Desktop | Win32/GDI, light/dark theme, tray variants, startup preferences, structured schedule editor, hard countdown and Windows toast integration with reported tray fallback |
| Profiles/rules | SQLite CRUD, permanent Default, duplicate/import/export, domain/exact/wildcard/regex/IP/CIDR/categories, independent website/app allow-only lists and cross-profile block wins |
| Schedules | Many-to-many profile links with legacy migration, multiple/overnight/full-day windows, grace, work/break intervals and scheduled hard lead/tail |
| Locks | Service-side restrictions, persisted hard triggers, no pause/override/test bypass, protected uptime evaluation and same-boot checkpoints |
| Browser blocking | Chromium MV3 with split private contexts, Firefox-family companion, managed Chrome/Edge domain policies, optional hosts fallback, loaded-profile/private-permission watchdog and restricted native messaging |
| Network | Transactional WFP address filters, DNS refresh bypassing owned hosts entries and drop-event telemetry grouped by IP |
| Applications | Configurable WMI/polling, verified process identity/descendants, trusted FocusGuard/Windows image exclusions, critical/session-zero exclusions, session title observations and ephemeral UI events independent of logging |
| Statistics | Full DB totals with period/profile filters, rolling24h, bounded target lists with remainder/truncation metadata, hourly/daily groups and bounded recent snapshots |
| Backup | Authenticated encrypted archives, v3 shared-schedule payload/legacy import, daily/weekly DPAPI recovery archives, owned retention and current-password checks for automatic restore |
| Protection | SYSTEM installation ownership, read/execute ACLs, directory/EXE file guards, SHA-256 verification, lock-sensitive SCM/process ACLs and recovery |
| Packaging | Six programs, browser assets/native registration, integrity manifest, toast AUMID shortcut, native-registry OS gate and authorized removal |

The service authenticates the actual IPC caller/session. Browser heartbeats additionally require the installed native-host executable and verified browser ancestry. A JavaScript-supplied PID alone is not accepted as proof. Health status distinguishes companion connection from mandatory per-browser requirements.

Version 1.1.2 changes enabled allow rules to deny nonmatching targets of the same type in each active profile. Matching allows win inside their profile but do not defeat another profile's restriction. Empty or disabled allowlists do not activate allow-only behavior. Existing stored rules immediately use the new semantics when active; read the [upgrade note](wiki/Home.md#profiles-and-rule-decisions) before upgrading an active configuration. The shared engine, companion matcher and managed-policy planner use the same profile decisions. Application safety exclusions are checked against canonical installation paths and process identity rather than untrusted filenames.

The service continues enforcement when the desktop exits. Chromium guard inspection selects loaded profiles from open file paths belonging to verified browser processes. An unused saved profile does not cause a configured Chrome Beta process to fail its companion check. An unreadable or unverifiable loaded profile remains a reported compliance failure. Previously observed heartbeat identities are conservatively retained until that browser process exits; see [profile lifecycle limits](wiki/Browser.md#browser-profiles).

The Chromium companion uses split private contexts to display its packaged block page in incognito/InPrivate. Both contexts use the same installation UUID and separate session-permit ranges. The regular context owns dynamic-rule publication so private startup cannot overwrite newer rules with cached policy. Policy updates invalidate existing permits. Private-window block-history reports remain omitted.

Browser termination runs on a separate watchdog thread so DNS resolution or DB exports do not hold the 30-second deadline. Shutdown and uninstall gates prevent later mutations or stale-snapshot protection reapplication after removal is committed.

Hard Mode allows new schedules but rejects changes to existing schedules. Removal requires no FocusGuard password outside Hard Mode, including during Locked Mode or ordinary active schedules. The installer requires the matching service to be reachable and rechecks Hard Mode at commit. The companion can save only its custom block-page message through a narrow native command while settings are editable.

## Boundaries

- User-mode WFP management cannot supply the kernel redirect callout described in the original specification. No root certificate or TLS interception key is installed. See [Microsoft WFP redirection](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection).
- IP addresses are not hostnames. Hostname allow-only lists are enforced by the required browser companion rather than a deny-all Windows IP rule that would interrupt permitted sites and system services. Explicit IP/CIDR blocks remain enforced. Shared hosting can cause collateral blocking. WFP statistics are IP connection events, distinct from companion navigation reports.
- Chromium [declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) acts before proxy routing. Browser-specific source, registration, signing and private-permission requirements are documented in [Browser setup](wiki/Browser.md).
- Chrome [URL policy precedence](https://support.google.com/chrome/a/answer/9942583?hl=en) differs from profile decisions. Representable allow-only lists use HTTP/HTTPS denial with the final permitted hostname regions. Complex rules or unrepresentable profile combinations use exact-host fallback with reported limitations; the companion supplies the full decision. Independent policy conflicts and refresh delays remain visible.
- Browser identification and user-mode anti-tamper controls are not a zero-loophole boundary against a custom executable, elevated ownership/debug privileges, kernel drivers or offline access. The integrity manifest is not a publisher signature or automatic repair source.
- Protected timers preserve elapsed uptime across same-boot restarts. Offline/reboot clock changes lack a trusted external clock. The app does not alter global time-service policy.
- The database is ordinary SQLite protected by ACLs, not SQLCipher. Portable archives use encryption/authentication. Automatic archives depend on machine DPAPI.
- Firefox/Firefox Beta permanent add-on installation requires Mozilla signing. No signing account credentials are supplied in this repository. Source/unsigned packages and optional local signing (`compile.bat -SignFirefox`) are provided.

Other original-specification items not implemented include a draggable weekly calendar, user-defined categories, dated per-rule allowlists, a store-package picker with icons, PDF statistics export, TLS page interception and kernel anti-tamper/automatic binary repair. These are not advertised as working settings.

## Automated verification

See the [latest local validation record](VALIDATION.md) for the tested builds and packaging results.

Core tests cover rule/IP matching, allow-only decisions by target, inactive/disabled rules, intersecting profiles, schedule boundaries, shared-profile migration, full-day/overnight windows, persistence, transactions, lock/override rejection, passwords, backup tampering, protected clocks, DB statistics and ephemeral app events. Browser planner tests exercise profile precedence, allow-only compilation, expired overrides, conservative fallback and hosts-section preservation/rejection without machine writes.

Automatic-backup tests exercise due times, retries, state recovery, restore, DPAPI tampering and owned retention. Companion tests run on Node.js 24. Native-host tests check framing, origin validation and command isolation. Browser-guard state tests use synthetic process identities/time and do not terminate live browsers. Invalid browser-policy journal tests confirm that corruption reports an error without stopping the service or writing machine policy.

HTTP tests launch only the local preview child and check health, routes, branding, escaping, Host validation and methods. Asset checks verify shipped hashes, extension identities, native manifests and referenced files. MSI tests execute only AppSearch in a restricted session, checking x64, OS boundaries, browser registration, startup arguments and toast identity without installation.

The earlier Release SegFault came from a dangling JSON items proxy returned by `defaultSettings().items()` under C++20. Retaining the defaults object fixes that lifetime bug. AddressSanitizer reproduced the old stack-use-after-scope failure. Default-initialization/reopening/rollback regressions remain in the suite and CI preserves failed CTest output.

The old MSI gate used compatibility-sensitive `WindowsBuild`. On actual Windows build19045 it reported9200. The new gate reads native `CurrentBuildNumber` through AppSearch, following [WiX guidance](https://docs.firegiant.com/wix/tools/launch-conditions/). Tests cover actual lookup, minimum/newer builds, missing/malformed values, 32-bit rejection and maintenance exemption.

Local checks and release builds use LLVM-MinGW through `compile-fg\compile.bat`. Visual Studio (MSVC) builds are supported through the CMake presets. Local success does not claim a published release.

## Installed integration checks

Hidden native COMCTL tests exercise category switching, viewport preservation and rendered lock controls without RPC or installed-app interaction. Real Chrome and Edge tests use temporary profiles to verify worker startup and native connectivity. Toast display, elevated install/upgrade/uninstall, live service recovery, actual file rename/delete attempts and end-to-end VPN/private-browser behavior still need a disposable Windows VM. Automated tests do not activate enforcement on the user's machine.

1. Install the test MSI and both browser companions as appropriate. Confirm each browser's extension/private-access health.
2. Test each named supported variant with VPN off/on, VPN extensions, DoH, private windows, pre-opened tabs, caches, multiple browser profiles and restarts. Verify an unused saved Chromium profile does not trigger closure. Open an unconfigured profile and verify the reported grace period. Remove the companion or private access and verify closure after the deadline. Fully exit the desktop and confirm service enforcement continues.
3. Test known unsupported browsers and inspect classification failures. Do not infer detection of arbitrary custom software from a known-browser test.
4. Block a disposable app. Test WMI/polling, descendants, title rules and overlays with logging on/off. Activate website and app allowlists separately. Verify nonmatching targets are denied, permitted targets remain usable and several active profiles restrict access to their shared matches. Test required login/content hosts and application helpers. Verify trusted FocusGuard/Windows exemptions without granting an exemption to an unrelated renamed executable.
5. Select several profiles in one split-day schedule. Test gaps, midnight, overlaps, grace/break cycles and hard lead/tail intervals.
6. Verify day/hour/minute hard countdowns and rejection of pause, override, test-stop, imports and reset while locked/hard. During Hard Mode verify that new schedules can be added but existing ones cannot be edited, deleted or disabled. Verify repair/uninstall is rejected during Hard Mode and permitted without a FocusGuard password outside Hard Mode, including during Locked Mode and ordinary schedules.
7. Verify startup, tray styles, notifications, multiple desktop windows, automatic backups and restoration.
8. Use a separate production VM for file ownership/ACL and file-guard tests. End locks, authorize removal and verify owned browser/hosts state restores while independent entries and ProgramData remain.
