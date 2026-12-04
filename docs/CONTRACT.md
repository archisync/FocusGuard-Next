# Internal interfaces

`fg::Engine` owns all SQLite data and decisions. The service serializes Engine access.
`fg::Client::call(command, args)` uses authenticated local named-pipe binary IPC.
Every response contains `ok` and optional `error`. Errors are displayed, never assumed successful.

Commands:

- `snapshot`: returns `profiles`, `schedules`, `settings`, `logs`, `events`, `categories`, `hard_mode`, `locked`, `first_run`, `health` (health supplied by service).
- `setup`: password, confirm, hint. Test accepts `test`; prod minimum 8.
- `profile.save`: id (0=create), name, description, color, priority.
- `profile.delete`, `profile.duplicate`: id.
- `profile.activate`: id, active (boolean).
- `rule.save`: id (0=create), profile_id, target (`website`/`app`), list (`blocklist`/`allowlist`), match (`domain`/`exact`/`wildcard`/`regex`/`ip`/`cidr`/`category` or `exe_name`/`exe_path`/`store_pfn`/`window_title`), value, enabled, note. Domain includes the root and every subdomain; every hostname match covers all paths.
- `rule.delete`: id, target.
- `rule.test`: match, value, host.
- `schedule.save`: id (0=create), profile_ids array with legacy profile_id fallback, name, enabled, recurrence (`daily`/`weekly`/`one_time`/`custom`), days (Sun bit0), start_date/end_date ISO, windows array of {start:"HH:MM",end:"HH:MM"}, hard_mode, pre_minutes, post_minutes, breaks, work_minutes, break_minutes, grace_seconds. An end time can be 24:00. Hard Mode permits creation but rejects edits, deletion and disabling of existing schedules.
- `schedule.delete`: id.
- `hard.set`: enabled, password, seconds (0=manual, positive=countdown).
- `lock.set`: enabled, password.
- `settings.save`: values object; editable keys are defined in `src/shared/settings.h`. Unsupported or managed keys reject the entire batch. Legacy backup settings remain validated and preserved; they do not enable unavailable features. `password.change`: current, password, confirm, hint.
- `web.presentation.save`: message string limited to 1000 UTF-16 code units. Updates only `web.block_page_custom_message` and requires an editable engine. The native bridge accepts only this message field; browser snapshots expose `presentation_editable` for the popup.
- `override`: profile_id, target_type (`website`/`app`/`profile`), target, password, seconds.
- `export.profile`: id -> data object; `import.profile`: data object.
- `export.backup`: password -> data (hex binary .fgbak); `import.backup`: password, data hex.
- `test.reset_locks`, `test.stop_schedules`, `test.clear`: test-only.
- `health`, `ping`, `service.stop`, `service.restart`, `uninstall.prepare`: handled by service (test commands gated at compile time).
- `app.windows`: window-title observations, accepted only from the installed `FocusGuardHelper.exe` (as `browser.heartbeat` is only from `FocusGuardBrowserHost.exe`).
- `uninstall.authorize`: rejects Hard Mode; no password required outside Hard Mode. `uninstall.validate` and `uninstall.commit` recheck the current service state for MSI. Commit is accepted only from a LocalSystem caller (the MSI deferred custom action); it releases owned enforcement/protection and freezes mutations until removal or service restart. Unreachable service is a verification error.

Snapshot profile: id,name,description,color,priority,is_active (manual),effective_active,hard_mode,scheduled,website_rules and app_rules arrays. Rule: id,profile_id,list,match,value,enabled,note.
Snapshot schedule: same keys as save plus id, active and next_activation (epoch seconds or 0).
Decision: blocked (boolean), profile_id, profile_name, remaining (seconds, 0 indefinite), hard_mode.
Settings are a flat object of dotted keys with string values. Events: profile_id,event_type,target,blocked_at. Logs: timestamp,event_type,details,severity.
Times in IPC are epoch seconds. UI must not access SQLite or perform privileged operations.

## Allow-only decisions in 1.1.2

For each effective profile and target type independently, at least one enabled `allowlist` rule enables allow-only behavior. A matching allow rule permits that target within the profile even when a block rule also matches. Without a matching allow, allow-only profiles deny the target; profiles without enabled allow rules deny only matching block rules. Every effective profile must permit the target. Website rules never activate app allow-only behavior or vice versa. Empty lists, disabled allow rules and inactive profiles do not activate allow-only behavior. Global website/app enable settings and permitted temporary overrides retain their existing gates; no override applies in Locked Mode or Hard Mode.

This changes the meaning of existing enabled allow rules from exception-only to allow-only. There is no schema migration or automatic change to saved profile activation. See the [upgrade note](wiki/Home.md#profiles-and-rule-decisions) before applying the new engine to an active configuration.

The application monitor excludes FocusGuard's installed components, critical Windows processes, session-zero services and protected Windows infrastructure before considering termination. It validates process/session identity and resolves trusted image paths. The pure engine matcher does not grant exemptions based on executable names alone. See [application safety checks](../src/service/app_monitor.cpp) and [protected image paths](../src/service/app_safety.h).

Website allow-only decisions cover HTTP/HTTPS browser targets through the required companion. Managed URL policies add broad HTTP/HTTPS denial only when the final allowed regions can be represented faithfully. Hostname allowlists do not compile into a deny-all WFP policy for Windows IP traffic. Explicit IP/CIDR blocking remains a separate layer.

## Browser service boundary

The installed service owns browser enforcement independently of desktop lifetime. The native host accepts only `browser.snapshot`, `website.check`, `website.blocked`, `browser.heartbeat` and `web.presentation.save`; caller and browser ancestry are independently verified. Chromium profile inspection uses verified live browser file paths to select loaded profiles instead of inspecting every saved profile as though it were running. Browser guard health includes the specific `profile_issue` alongside its compliance reason and deadline.

Chromium split private contexts share one installation UUID. The regular context publishes shared dynamic DNR rules while each context owns a separate range of session permits. A changed regular policy invalidates both contexts' permits. Private contexts wait for the regular profile identity instead of inventing another heartbeat identity. Private-window navigation is enforced without companion blocked-history reports.

Service health includes service_pid, wfp_open, filter_count, proxy_http, proxy_https, wmi_active, polling_active, db_ok, db_size, kills_today, web_limitations, protection_status.

Build: root CMake links a static fg_shared (engine.cpp, policy.cpp, crypto.cpp, client.cpp, wire.cpp), sqlite3, nlohmann_json, ZLIB. Include paths src/shared and repository root. Windows links bcrypt, crypt32, advapi32, shell32, user32, ws2_32. Optional service/proxy dependencies decided by owners and communicated to root.
