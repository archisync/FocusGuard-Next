# FocusGuard user guide

This is the repository wiki for the native Windows app. Start here for daily use and read the [settings reference](Settings.md) for every setting. [Browser setup and VPN blocking](Browser.md) explains the Chromium/Firefox companions, mandatory private access and the 30-second browser guard. [Firefox packaging and signing](Firefox-signing.md) covers the unsigned package and optional signing workflow. [Publishing, signing and store listings](Publishing.md) explains code-signing certificates, release verification and the Chrome Web Store and Firefox Add-ons listings. These pages live in the normal repository so they travel with each version.

## Installation and first launch

FocusGuard supports x64 Windows 10 version 1903/build 18362 or newer and Windows 11. The MSI reads the native `CurrentBuildNumber` registry value. Windows 10 22H2 build 19045 satisfies this requirement even when Windows Installer reports an older compatibility build.

Install the MSI as the Windows user who will manage FocusGuard and approve Windows elevation. The installer records that account as the owner. When an interactive installation finishes, it asks whether to open FocusGuard now; the app then opens as your normal (non-administrator) user. Silent installations (`msiexec /qn`) do not ask. If FocusGuard was already running during an upgrade, it restarts into the new version on its own, staying in the tray if it was there; if it wasn't running, the installer asks whether to open it. The engine and watchdog run as Windows services. The desktop app and helper run in the interactive user session. Opening an EXE from an extracted build directory does not install its services or its browser native host.

Production uses `Program Files\FocusGuard` and `%ProgramData%\FocusGuard`. Test builds use `FocusGuard-Test`, separate services and separate data. The test logo has an amber test badge. Use a dedicated installation directory. Production file protection deliberately refuses a generic parent directory.

On first use choose a password and an optional hint. Production passwords require at least eight characters. The test setup suggests `test`. There is no password reset or recovery mechanism. The hint is plain text, so do not put your password in it.

The default theme follows Windows light/dark appearance with a sky-blue accent and logo. You can change appearance in Settings. The desktop can start minimized and can stay in the system tray when closed. The services keep enforcing active rules when the desktop window is closed.

## Profiles and rule decisions

A profile groups website rules and application rules. Add a profile for work, study or another purpose. The permanent Default profile cannot be deleted. Profiles can be renamed, duplicated, manually activated or activated by schedules. Several profiles can be active together.

Each profile has separate website and application blocklists and allowlists. An active profile with at least one enabled website allow rule permits only matching websites. An active profile with at least one enabled application allow rule permits only matching applications, subject to the Windows safety exemptions below. Nonmatching targets of that type are denied even if the blocklist is empty. A matching allow rule wins over a block rule inside the same profile.

An empty allowlist or one containing only disabled rules does not enable allow-only mode. That profile then blocks only matches in its enabled blocklist. Inactive profiles do not restrict either target type. Website and application lists are independent: a website allowlist does not restrict apps and an app allowlist does not select allowed websites. If an app allowlist is active, add your browser application before trying to use an allowed website.

Every active profile must permit the target. For example, if Study allows `docs.example` and `mail.example` while Work allows `docs.example` only, only `docs.example` is permitted by both profiles. An allow in Study also cannot defeat a block in Work. Separate allow-only profiles therefore narrow access to their shared matches. Add several allowed targets to the same profile when you want them all available together.

**Upgrade behavior in 1.1.2:** earlier versions treated allowlists as exceptions only. Existing enabled allow rules now activate allow-only behavior when their profiles are active. The saved rules and profile activation settings are not rewritten. Review existing allowlists and required helper apps before upgrading an active configuration. Disable or remove allow rules while settings are editable if you want that profile to use blocklist-only behavior.

Use rule enable/disable controls to retain a rule without applying it. Notes describe why a rule exists. Rule tests evaluate the matcher without activating a block. A matcher result alone does not prove that a particular network path is intercepted.

### Website rules

| Type | Example | Meaning |
|---|---|---|
| Domain | `example.com` | The root and every subdomain, including `www.example.com` and `media.example.com`. All URL paths on those hosts are covered. |
| Exact | `example.com` | Only that normalized hostname. Add `www.example.com` separately if needed. |
| Wildcard | `*.example.com` | Matching subdomains. It does not include the bare `example.com`. Add both rules to cover both. |
| Regex | `^media[0-9]+\.example\.com$` | A constrained case-insensitive regular expression matched against the entire hostname. |
| IP | `192.0.2.15` or `2001:db8::15` | The exact address. |
| CIDR | `192.0.2.0/24` | An IPv4 or IPv6 network range. |
| Category | A bundled category name | The bundled domains and their subdomains. These are local lists, not a continuously updated cloud classifier. |

Choose **Domain** to block an entire site. For example, `example.com` covers `https://example.com/watch`, `https://www.example.com/` and `https://media.example.com/video` while leaving `unrelatedexample.com` outside the rule. **Exact** covers every path on the entered host but does not add its subdomains. Existing Exact rules keep their original meaning.

Regex rules are limited to 256 characters. Groups, alternatives, backreferences and counted repetitions are rejected. The conservative syntax limits expensive expressions in the service. Website rules match hostnames, so they cannot restrict just one URL path or inspect page content. Full URLs entered in Domain or Exact rules are normalized to hosts.

Website allow-only mode covers HTTP/HTTPS traffic. Internal browser pages used for setup and FocusGuard's local companion pages remain available. A site can depend on other domains for sign-in, scripts, images or video. Add those domains to each applicable allow-only profile if needed. Use **Domain** when a permitted site should include its subdomains; permitting `example.com` does not automatically permit a separate content-delivery domain such as `example-assets.net`.

Browser-level rules are essential for reliable hostname decisions with VPNs or proxy extensions. The service also applies WFP address blocks and an optional hosts-file fallback. Supported browsers require a working companion with private-window access whenever an effective profile contains an enabled website block or allow rule. Missing protection can close a supported browser after 30 seconds; detected unsupported browsers are closed when observed. Read [Browser setup](Browser.md) and configure every browser profile you open before activating website rules.

### Application rules

Application rules can match executable names, full paths, package family names or window titles. The engine observes process starts through WMI and reconciles running processes by polling. Window titles come from the user-session helper because the service runs in session zero.

An application allowlist denies other eligible user applications while its profile is active. FocusGuard's own installed programs remain usable. Critical Windows processes, session-zero services and protected Windows infrastructure are excluded from termination. This includes trusted Windows shell, sign-in, elevation and installer components so Windows and permitted removal remain usable. These safeguards use process identity and trusted installation paths; renaming an unrelated program to a FocusGuard or Windows filename does not grant a general exemption. Add legitimate helper executables separately when an allowed application needs them.

Always kept running, when the image is in its administrator-only Windows location:

- Shell and sign-in: Explorer, Start, search (SearchHost/SearchApp), the lock screen (LockApp), Windows 11 quick settings (ShellHost), window frames for Store apps (ApplicationFrameHost), the Store file picker, and background tasks of Windows' own packages (publisher ID `cw5n1h2txyewy`).
- Typing: the text-input, emoji and IME panel (TextInputHost), input method editors under `System32\InputMethod` and `Windows\IME`, CTF Loader and the Windows 10 touch keyboard (TabTip).
- Security and printing: SmartScreen, credential prompts (CredentialUIBroker), UAC, Windows Security and Defender (including its per-session helper), and printing from 32-bit apps (splwow64).
- Accessibility: Narrator, Magnifier, the On-Screen Keyboard, Voice Access and the Ease of Access helpers.

Not exempt, so allow them yourself if needed: Windows Settings (`SystemSettings.exe`), Task Manager, Command Prompt, PowerShell, `rundll32.exe` and the WebView2 runtime (`msedgewebview2.exe`). Many desktop apps, including WhatsApp, Teams, Outlook and some Electron or Store apps, show their content through WebView2. If an allowed app opens blank or closes its window, allow `msedgewebview2.exe`.

### Adding Microsoft Store apps

Store apps install under a versioned `WindowsApps` folder, so a path rule breaks on the next update. Match them by package family name instead:

1. Start the app, then open its profile's **App rules** and choose **+ Add** under the allowlist or blocklist.
2. Set **Match type** to `store_pfn` and pick the app's package name from the list. Running Store apps appear after the executable names, for example `Microsoft.WindowsCalculator_8wekyb3d8bbwe`.
3. If the app is not running, run `Get-AppxPackage *name* | Select Name, PackageFamilyName` in PowerShell and paste the `PackageFamilyName`.

Some apps use more than one package. For example, WhatsApp can run from both `5319275A.WhatsAppDesktop_cv1g1gvanyjgm` and a second `5319275A.…` package, so add each one shown while the app is open. Bulk add recognizes a line without `.exe` that contains `_` as a package family name.

The service checks process identity again before termination. Optional child-process termination applies to verified descendants and retains the same safety exclusions. A program running with privileges the service cannot act on can report an enforcement error. Test rules against disposable applications rather than work with unsaved changes.

A blocked application can show a cooldown overlay with its profile, remaining time, quote and custom text. Its fullscreen, opacity and color preferences are separate from the main window and website block page.

## Schedules with several profiles

Open the schedule editor and check every profile that the schedule should activate. The selection is one shared schedule, not a set of unrelated copies. Editing its timing updates all selected profiles. Up to 256 profiles can belong to one schedule. Deleting a profile removes that association; a schedule with no remaining profiles is removed.

Choose daily, weekly, custom weekdays or a date-bounded recurrence as offered in the form. Dates use `YYYY-MM-DD`. Times use local 24-hour `HH:MM`. Start boundaries are included and end boundaries are excluded. An overnight window belongs to the day on which it starts.

Use **Add window**, **Edit window** and **Remove window** to build the daily window list. For the requested split day:

1. Select the desired profiles and weekdays.
2. Add `09:00` to `17:00`.
3. Add `19:00` to `22:00`.
4. Save the schedule.

Those profiles are scheduled during both windows with a two-hour gap. A window such as `22:00` to `06:00` continues into the following day. `00:00` to `24:00` represents a full day. The editor and engine validate times and reject empty or invalid windows.

Several schedules may overlap. A profile remains scheduled while any applicable schedule requires it. If one schedule is in a break while another requires blocking, blocking still applies. A manually activated profile also remains active outside a schedule.

You can create an additional schedule during Hard Mode. Existing schedules remain protected: editing, deleting or disabling them is unavailable until the configuration becomes editable. A newly saved schedule also becomes an existing schedule, so check its profiles and time windows before saving. Locked Mode without Hard Mode prevents creating schedules until settings are unlocked.

### Grace periods, breaks and scheduled hard mode

A grace period delays blocking at the start of a window. Optional work/break cycles alternate the configured work and break durations inside that window. Overlapping windows are evaluated together, so a break cannot cancel another active blocking window.

Scheduled Hard Mode can begin before a window and continue after it through configured lead/tail minutes. It covers grace and break intervals too. A scheduled break is a previously configured part of the schedule. It does not expose a manual pause or override while locked.

## Locked Mode and Hard Mode

Locked Mode protects configuration. Hard Mode protects existing configuration until the applicable lock condition ends while allowing additional schedules. These restrictions are enforced by the service, not just by disabled buttons.

There is no pause, temporary override, Stop All, reset, clear or restore bypass while Locked Mode or Hard Mode is active. Test builds follow the same lock rules. Existing temporary overrides are revoked when a lock begins. Uninstall and installer maintenance follow a separate rule: they are allowed without a FocusGuard password whenever Hard Mode is inactive, including during Locked Mode or an ordinary active schedule.

The Hard Mode form has separate **Days**, **Hours** and **Minutes** boxes. Hours range from 0 to 23 and minutes from 0 to 59. The total timed duration can be at most 365 days. A timed lock must expire. Entering zero in all three boxes chooses an indefinite manual hard lock, which has no automatic end and uses the permitted password unlock operation.

The app shows the live remaining duration and the expected relaxation time. Scheduled and manual hard triggers can overlap. The display reflects the last currently applicable hard end; if a manual indefinite trigger exists it states that there is no automatic end. A later recurrence can activate Hard Mode again.

When timer clock protection is enabled, evaluation advances from Windows uptime rather than reacting to wall-clock edits. The checkpoint persists across a service restart on the same boot. The displayed expected local end may move with a corrected system clock while the remaining duration stays protected. Reboots and offline clock edits cannot be authenticated by this user-mode application without an external trusted clock. This setting does not take control of the Windows time service or remove permission to edit the global system clock.

Schedules follow the Windows time zone recorded by the service. A time-zone or automatic daylight-saving change made while Hard Mode, Locked Mode or any schedule is active is deferred: schedules keep the recorded zone, including across a restart, until protection ends, and the audit log records `TIME_ZONE_CHANGE_DEFERRED`. Outside protection the new zone is adopted at once (`TIME_ZONE_CHANGED`).

Outside lock modes and active schedules, temporary overrides use the configured website/application default duration. They are bounded and recorded. Restoring a backup or editing profiles requires an editable state.

## Statistics and activity

Statistics offers **Last 24 hours** as a rolling period, distinct from the current calendar day. Other date/period filters and per-profile selection apply to database-backed summaries. The 24-hour view includes hourly activity. Top targets and daily summaries are aggregated from stored events, so the short recent-activity list does not cap totals.

The target table shows up to 1,000 target/type/profile groups. If more exist, an **Other targets** row gives their combined count. Totals still include every retained event. CSV exports the displayed groups and this remainder row; it is not a complete per-target archive beyond that limit.

Application counts represent recorded terminations. Website counts include two kinds of event:

- Normal-window browser companion navigation blocks are recorded under the normalized hostname after the service rechecks the rule. The companions omit private-window block-history reports.
- WFP connection drops are recorded under the destination IP because an encrypted connection does not reliably reveal a hostname.

These are enforcement events, not unique users, unique pages or time spent browsing. A page may make several connections and can contribute both browser and network events. WFP cannot distinguish ordinary from private browsing when reporting destination-IP drops. The service deduplicates rapid repeated events for the same target. A browser block that occurs while the native service is disconnected can be enforced from cached rules without a corresponding server statistic. See [browser statistics and their limits](Browser.md#network-fallback-and-statistics).

Turn on website request logging and application kill logging to collect the relevant events. Turning logging off does not disable blocking or erase existing history. Activity retention settings prune audit history; block statistics remain available until an explicit permitted clear/reset operation or data replacement. Exported CSV fields are escaped to avoid spreadsheet formula execution.

The activity view records profile and schedule transitions, lock changes, backup results and protection failures. Dashboard health reports the actual service, WFP, browser policy, companion, backup and integrity states. An error is not a successful protection status.

## Settings

All configurable keys in the current app have a working consumer. System-owned values such as database location and IPC pipe name remain read-only. Pause/override duration settings are absent from locked-mode controls because those operations are unavailable there.

Settings are validated and saved transactionally. Invalid batch edits are rolled back. See the [complete settings reference](Settings.md) for defaults, units, boundaries and exactly what each preference changes.

Both browser companions also offer a **Block-page message** field in their toolbar popup. It saves the same setting used by the desktop and applies across profiles. The companion must be connected and configuration must be editable: no Hard Mode, Locked Mode or currently active schedule. Saving is restricted to this message and does not expose general settings or rule editing through the browser. See [custom block-page messages](Browser.md#custom-block-page-message).

## Exports and backups

Profile JSON is a portable readable format for selected rules and schedule data. Full `.fgbak` backups are compressed, password-encrypted and authenticated. Use them when moving to another Windows machine. Export uses your current app password. Restoring a portable archive requires that archive's password and an editable app state. It preserves the current app's password rather than importing old credentials. Automatic `.fgauto` restoration additionally checks the current app password.

Current full backups store each shared schedule once. Import accepts the previous backup layout and migrates existing single-profile schedules. Password hashes and active lock secrets are not returned by ordinary snapshots or exported as reusable credentials.

Automatic backups run daily or weekly in `%ProgramData%\FocusGuard\Backups` or the test equivalent. They run when due while the service is running, including after a missed interval. The keep count rotates only FocusGuard's own automatic archives. Failed exports do not advance the success timestamp.

Automatic files use `.fgauto`. Windows machine-scope DPAPI protects a randomly keyed encrypted archive; no user password is saved for unattended backups. These archives are local-machine recovery files and are not portable substitutes for `.fgbak`. Access is also governed by the data-folder permissions. Use Restore Backup and select `.fgauto` on the original machine. Normal password and lock checks still apply.

The include-logs and include-statistics preferences apply to full backups. Dashboard backup status shows the last success or error. Profile imports are validated before committing and malformed archives do not partially replace the database.

## File protection and service recovery

In production, the installed service assigns the dedicated installation tree to SYSTEM and gives administrators and ordinary users read/execute permissions. The service holds the installation directory against rename/deletion and holds EXEs against writes and rename/deletion while running. It rechecks permissions at the configured tamper interval. Test builds skip this file hardening.

The build creates an `integrity.json` SHA-256 manifest of shipped programs and companion assets. The service checks it at startup when enabled and periodically afterward. It reports changed or missing files rather than silently replacing them with an unverified executable. The manifest is an integrity aid protected by installation permissions, not a publisher signature.

Locked states also restrict service configuration/stop permissions and the service process handle permissions. The service checks its current lock state before accepting a stop. SCM recovery actions and the watchdog restart unexpected failures. The helper supplies user-session observations and respects desktop startup preferences.

An elevated administrator with ownership/debug privileges, a kernel driver or offline disk access can defeat user-mode controls. FocusGuard does not claim an unkillable process or protection against a machine owner with recovery access. It does not modify Secure Boot or install a kernel anti-tamper driver.

## Uninstall, repair and upgrades

Use the app's uninstall action or Windows Installed apps whenever Hard Mode is inactive. No FocusGuard password is required. Locked Mode and ordinary active schedules do not prevent removal. Windows may still request administrator elevation. Active timed or scheduled Hard Mode prevents removal or installer maintenance until its protected period ends; an indefinite manual hard lock must first be ended through its permitted password unlock operation.

The MSI checks the service again immediately before stopping it. Once removal is committed, new mutations are rejected to prevent Hard Mode from starting between the final check and service removal. This makes Locked Mode a configuration lock rather than an uninstall lock.

Use the Windows account that manages this installation. Its matching service must be available so the installer can verify Hard Mode and release protection. If that service is damaged or stopped, restore service availability first. The installer reports this condition instead of assuming that an unreachable service is unlocked.

Approved removal restores owned browser-policy entries, removes the app's managed hosts section and releases file guards before Windows Installer removes programs and services. Independent browser policies and unrelated hosts entries are preserved. The unpacked browser companion may remain listed in the browser after its folder is removed; remove that extension entry from the browser's Extensions page.

ProgramData is retained so an accidental uninstall does not erase profiles. Export a portable backup before upgrading or changing variants. Test and production data are intentionally separate.

## Troubleshooting and validation

| Symptom | What to check |
|---|---|
| Supported Windows reports an old-version warning | Use the newly built MSI. The launch condition should show the native build number. An old downloaded MSI still contains the old condition. |
| Website works through a VPN | Follow the [browser setup guide](Browser.md). Confirm the matching companion, private access, service browser guard and managed-policy health. Test every profile and the specific VPN mode. |
| Browser closes after a countdown | The companion or private permission is missing, stale or not verified in a checked profile. Complete [browser setup](Browser.md) before activating rules. Detected unsupported browsers are closed when observed. |
| Edge says the native messaging host was not found | Check the popup's Test/Production label and load the companion matching the installed MSI. The repository's source manifest is Production; use the generated test folder for a test installation. See [native-host troubleshooting](Browser.md#native-host-not-found-or-stuck-connecting). |
| Chrome reports top-level await or the popup remains at Connecting | Reload the companion from the installed (or freshly built) `browser-extension` folder. An older loaded folder still contains the failed worker. See [browser startup troubleshooting](Browser.md#native-host-not-found-or-stuck-connecting). |
| Firefox rejects an unsigned XPI | Firefox release and Beta require Mozilla signing for permanent installation. Install the Mozilla-signed XPI that matches your MSI. See the [Firefox setup guide](Browser.md#set-up-firefox-firefox-beta-or-librewolf). |
| A website fails with no branded page | WFP or a managed browser policy may show a browser connection/policy error. The branded page needs the companion. |
| Counts are zero | Enable relevant logging. Check WFP telemetry and companion connection. Earlier visits cannot be reconstructed. |
| Desktop does not appear at login | Check Start with Windows and Start minimized. The engine can be running while the window is hidden. |
| A schedule affects an unexpected profile | Review the shared profile checklist and other simultaneous schedules. A manual profile activation also remains effective. |
| Files cannot be renamed or deleted | This is expected for an installed production copy. Use uninstall when Hard Mode is inactive; Locked Mode and ordinary schedules do not prevent removal. |
| Automatic backup cannot restore on another machine | Use a portable password-encrypted `.fgbak` instead. `.fgauto` depends on the original machine's DPAPI keys. |
| A toast does not appear | Check FocusGuard notification preferences and Windows notification permissions/quiet modes. A portable copy may use the tray fallback. |

Build and automated test instructions are in the [README](../../README.md). Installer smoke tests inspect the MSI without installing it. Core, backup and browser planner tests do not activate filters, change browser policy or terminate user programs. Live VPN behavior, browser permissions, elevated installation and tamper attempts should be verified in a disposable Windows VM with the same browsers and VPN configuration you intend to use.
