# Settings reference

[Return to the guide](Home.md)

Settings are stored by the service and apply after its next refresh, normally within a few seconds. The desktop reads them automatically. Startup choices affect the next automatic launch. Windows and browser policy refresh can take longer. An editable state means no Hard Mode, Locked Mode or currently active schedule. A manually activated profile alone does not freeze settings.

The key column is useful when inspecting an exported backup. Boolean values are `true` or `false`. Numeric values use the units shown below. The editor validates choices and ranges before saving.

## General and appearance

| Key | Default | Behavior |
|---|---|---|
| `general.start_with_windows` | true | Adds/removes the desktop app's Windows Run entry. The helper and watchdog respect this desktop-launch preference. The engine still starts with Windows to enforce scheduled rules. |
| `general.start_minimized` | true | Hides an automatic desktop launch in the tray. A manual launch opens the window. |
| `general.minimize_to_tray` | true | Closing hides the desktop in the tray. The Minimize button uses ordinary taskbar minimization. Neither action pauses service enforcement. |
| `general.check_for_updates` | false | Opt-in. When true, the desktop app asks GitHub for the latest release one minute after it starts and then once a day, and shows a notification once per new version. It never downloads or installs anything. **Help > Check for updates** works whether or not this is on. See [PRIVACY.md](../../PRIVACY.md#network-access). |
| `general.language` | en-US | Read-only in this build because only English resources are supplied. |
| `general.password_hint` | empty | Managed through password setup/change. Plain text. |
| `general.first_run_complete` | managed | Setup status owned by the application. |
| `general.install_path` | managed | Installed program location. Use the installer to select it. |
| `general.data_path` | managed | Service-owned ProgramData location. |
| `ui.theme` | system | `system`, `light` or `dark`. Controls the main app appearance. |
| `ui.accent_color` | #0284C7 | Sky blue by default. Choose `#RRGGBB` or `system` to follow the Windows accent. The shipped logo stays sky blue. |
| `ui.font_size_scale` | 1.0 | Main app font scale from 0.8 to 1.4. Windows DPI scaling applies as well. |
| `ui.sidebar_width` | 200 | Desired sidebar width from 160 to 400 logical pixels, constrained by the available window width. |
| `ui.show_status_bar` | true | Shows connection and status information at the bottom of the window. |
| `ui.show_toolbar` | true | Shows the top quick-action toolbar. The menu remains available. |
| `ui.compact_mode` | false | Uses smaller list-row spacing. |
| `ui.tray_icon_style` | color | `color`, `monochrome`, `white` or `black`. Recreates the tray icon in the selected style. |
| `ui.window_opacity` | 1.0 | Main-window opacity from 0.7 to 1.0. Separate from application cooldown overlays. |

## Website blocking and block page

| Key | Default | Behavior |
|---|---|---|
| `web.blocking_enabled` | true | Enables website decisions and enforcement. Disabling it while editable removes active website rules from the enforcement layers. Application blocking is separate. |
| `web.block_page_theme` | system | `system`, `light` or `dark` for the local preview and browser companion page. |
| `web.block_page_show_timer` | true | Shows the applicable profile countdown on the website block page. |
| `web.block_page_show_quote` | true | Shows the built-in focus quote. |
| `web.block_page_custom_message` | empty | Adds your text to block pages across profiles. The connected browser popup can save up to 1000 characters through its Block-page message field when settings are editable. Saving an empty message clears it. Text does not execute HTML or scripts. |
| `web.block_page_show_profile` | true | Shows the blocking profile name. |
| `web.dns_block_enabled` | true | Maintains an owned hosts-file section for known blocked hostnames, including IPv4 and IPv6 unspecified-address entries. This supports Windows resolver paths but does not intercept DNS packets or cover arbitrary wildcard names. Browser rules remain necessary for DoH/proxy/VPN paths. |
| `web.dns_refresh_interval` | 60 seconds | Refreshes addresses for WFP from 10 to 3600 seconds. Queries bypass the service's own hosts-file fallback. |
| `web.log_blocked_requests` | true | Persists website block events for statistics/activity. Browser-host events are rechecked before recording and WFP reports destination IP drops. Blocking continues when logging is disabled. |
| `web.override_duration` | 900 seconds | Default duration in the unlocked website override form, from 1 to 86400 seconds. No override control appears in Locked or Hard Mode. |
| `web.block_incognito_extra` | false | While browser blocks are active, additionally applies Chrome's incognito-disabled policy and Edge's InPrivate-disabled policy. Restore reinstates prior values. The mandatory companion/private-permission check still applies when this setting is false. It does not disable Firefox private windows. Existing windows can require closing/restarting. |
| `web.proxy_http_port` | managed | Production 8877 or test 8977. The local preview listens only on loopback. |
| `web.proxy_https_port` | managed | Reserved implementation metadata. There is no HTTPS interception listener in this build. |

See [Browser setup](Browser.md) for installing the companion, policy conflicts, private browsing and VPN coverage.

The companion's message editor changes only `web.block_page_custom_message`. The service rechecks the lock/schedule state when saving, so a form opened before a protected session begins cannot change the message after that session starts. Update the installed app and companion together to use this endpoint. Rule types are configured in the profile editor: **Domain** covers the root plus subdomains and every path while **Exact** covers only the entered hostname and its paths.

Website allowlists are configured per profile, separately from settings. Any enabled website allow rule in an active profile makes that profile allow-only: other HTTP/HTTPS targets are denied. An empty allowlist or one containing only disabled rules leaves blocklist-only behavior. Other active profiles can still deny a matching allowed site. The 1.1.2 upgrade changes older exception-only lists to this restrictive behavior without rewriting saved rules. See [profile decisions](Home.md#profiles-and-rule-decisions) before activating an existing list.

The browser guard is required during active website blocking rather than being an optional setting. An enabled block or allow rule can require protection. Chrome, its supported Beta/Dev channels, Edge, Firefox, Firefox Beta and LibreWolf need the matching companion with private-window permission. Missing protection closes a supported browser after its 30-second deadline. Detected unsupported browsers are closed while rules are active. Configure each loaded browser profile first; unused saved Chromium profiles do not trigger closure. **Block incognito extra** does not replace this setup. Closing the desktop leaves these service checks running.

## Application blocking and cooldown display

An active profile with an enabled app allow rule permits only matching eligible applications. This is independent of its website allowlist. FocusGuard and critical Windows processes/services remain protected from termination. Empty app allowlists and disabled allow rules do not enable allow-only behavior. Include the browser and legitimate helper programs you need before activating an app allowlist. See [application rules](Home.md#application-rules) for the safety exemptions.

| Key | Default | Behavior |
|---|---|---|
| `app.blocking_enabled` | true | Enables application decisions and termination. Website rules are separate. |
| `app.detection_method` | wmi_primary | `wmi_primary` uses immediate WMI observations plus slower reconciliation. `both` combines WMI with the selected polling interval. `polling_primary` uses polling without WMI subscription. |
| `app.polling_interval_ms` | 500 ms | Polling interval from 100 to 5000 ms. WMI-primary mode normally reconciles every five seconds and falls back to the selected interval when WMI is unavailable. |
| `app.kill_child_processes` | true | Also terminates verified descendant processes of a blocked application. Critical/session-zero exclusions still apply. |
| `app.show_block_screen` | true | Displays a cooldown overlay after an application is blocked. The desktop needs to be running to show it. |
| `app.block_screen_fullscreen` | true | Covers available monitors. False uses a smaller window near the FocusGuard window. |
| `app.block_screen_opacity` | 0.95 | Overlay opacity from 0.5 to 1.0. |
| `app.block_screen_color` | #0C1A2B | Overlay background as `#RRGGBB`. |
| `app.block_screen_show_timer` | true | Shows the remaining cooldown seconds. Hiding the text does not remove the cooldown. |
| `app.block_screen_show_quote` | true | Shows the short built-in quote on the overlay. |
| `app.block_screen_custom_text` | empty | Replaces the overlay's main message with your text. |
| `app.default_cooldown_seconds` | 30 seconds | Overlay duration from 1 to 600 seconds. It does not shorten a profile or hard lock. |
| `app.override_duration` | 900 seconds | Default in the unlocked application override form, from 1 to 86400 seconds. Unavailable while locked/hard. |
| `app.log_kills` | true | Persists application block events. Blocking and live overlay/notification events continue when retained logging is disabled. |

## Protection

| Key | Default | Behavior |
|---|---|---|
| `protection.tamper_check_interval` | 30 seconds | Rechecks installation permissions and file integrity from 5 to 300 seconds. Production file guards stay open between checks. |
| `protection.watchdog_interval` | 3 seconds | Watchdog cycle from 1 to 60 seconds. Deliberately stopped services are not treated as crashes. |
| `protection.integrity_check_on_start` | true | Checks the shipped SHA-256 manifest at service startup. Periodic integrity checks still run at the tamper interval. This does not download or repair changed files. |
| `protection.block_clock_change` | false | Protects schedule/countdown evaluation using an uptime clock and persisted same-boot checkpoints. Does not change the global Windows clock or time-service permissions. Offline changes across reboot are outside this protection. |
| `protection.block_task_manager` | false | Restricts Task Manager during Hard Mode. It is not a kernel process-protection mechanism. |
| `protection.block_registry_editor` | false | Restricts Registry Editor during Hard Mode. Other administrator methods remain outside the app's security boundary. |
| `protection.block_cmd` | false | Restricts Command Prompt during Hard Mode. |
| `protection.block_powershell` | false | Restricts PowerShell during Hard Mode. |
| `protection.log_tamper_attempts` | true | Writes detected protection/integrity failure events to audit/service logs. A normal Windows access-denied operation against a file does not automatically produce a FocusGuard event. |
| `protection.alert_on_tamper` | true | Shows a desktop alert for newly detected integrity/protection errors or tamper audit events. Requires the desktop and enabled notifications. |

Installed production files use SYSTEM ownership and read/execute permissions for other users even outside Hard Mode. Service/process restrictions become stricter in Locked or Hard Mode. Test builds deliberately omit production file hardening. No preference pauses or overrides an active lock. Uninstall remains available without a FocusGuard password whenever Hard Mode is inactive, including during Locked Mode. Authorized removal releases the file guards.

These controls do not prevent an administrator with ownership/debug privileges or offline disk access from changing the machine. They are not a kernel protection boundary.

## Notifications

The desktop detects transitions from service snapshots. It must be running for these notifications. Opening multiple desktop instances does not intentionally multiply alerts: one instance owns notification delivery. Windows notification permissions and quiet modes still apply.

| Key | Default | Behavior |
|---|---|---|
| `notif.enabled` | true | Master switch for FocusGuard notifications. |
| `notif.schedule_start` | true | Alerts when a schedule becomes active. |
| `notif.schedule_end` | true | Alerts when a schedule ends. |
| `notif.schedule_warning_minutes` | 5 minutes | Advance warning from 0 to 60 minutes. Zero disables advance warnings. |
| `notif.hard_mode_on` | true | Alerts when Hard Mode begins. |
| `notif.hard_mode_off` | true | Alerts when Hard Mode ends. |
| `notif.app_blocked` | false | Alerts for newly blocked applications. Separate from the cooldown overlay. |
| `notif.break_reminder` | true | Alerts when a configured schedule break begins. |
| `notif.break_end_warning` | true | Warns as a break approaches its end. |
| `notif.use_windows_toast` | true | Uses Windows toast notifications for an installed app with the registered Start-menu identity. An unregistered portable copy can fall back to the tray and reports the delivery mode. |
| `notif.sound_enabled` | true | Enables notification sound. |
| `notif.sound_type` | default | `default`, `subtle` or `none`. None remains silent even when the sound master switch is on. |

## Backup and advanced settings

| Key | Default | Behavior |
|---|---|---|
| `backup.auto_enabled` | false | Runs unattended `.fgauto` backups from the service. |
| `backup.auto_interval` | daily | `daily` or `weekly`, measured from the last successful backup. A due backup runs when the service next has an opportunity. |
| `backup.keep_count` | 5 | Retains 1 to 50 owned automatic archives. Does not remove manual portable backups. |
| `backup.include_logs` | true | Includes retained audit entries in full backups. |
| `backup.include_stats` | true | Includes retained block-event statistics in full backups. |
| `advanced.log_level` | info | Service-file severity threshold: `debug`, `info`, `warning` or `error`. Stored audit/event history is controlled separately. |
| `advanced.log_max_size_mb` | 10 MB | Service log rotation threshold from 1 to 100 MB. Rotated service files are bounded separately from database history. |
| `advanced.log_keep_days` | 30 days | Audit-history retention from 1 to 3650 days. Does not impose the recent-list display limit on statistics. |
| `advanced.allow_multiple_instances` | false | Allows multiple desktop windows when enabled. It does not create multiple engines or databases. A normal single-instance launch focuses the existing window. |
| `advanced.ipc_timeout_ms` | 5000 ms | Local IPC wait/transfer timeout from 1000 to 30000 ms. Very small values can report a timeout during expensive operations. |
| `advanced.ipc_pipe_name` | managed | Variant-specific authenticated local named pipe. |
| `advanced.db_path` | managed | SQLite database path controlled by the service. |
| `advanced.ca_cert_path` | managed | Reserved metadata. This build installs no CA and performs no TLS interception. |

Automatic backups live under the variant's ProgramData `Backups` directory. Use a password-encrypted portable `.fgbak` for migration to another machine. Read [Backups](Home.md#exports-and-backups) before relying on recovery files.
