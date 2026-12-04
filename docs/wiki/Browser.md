# Browser setup, VPN blocking and browser protection

[Return to the guide](Home.md) - [Firefox packaging and signing](Firefox-signing.md) - [Publishing and store listings](Publishing.md)

FocusGuard checks website names inside the browser before its VPN or proxy sends traffic. Windows Filtering Platform (WFP) also blocks destination addresses and the optional hosts-file section covers known names through the Windows resolver. Address blocking alone cannot identify every website hidden inside an encrypted VPN tunnel.

The companion is required while an effective profile contains an enabled website block or allow rule and website blocking is enabled. A website allowlist also requires protection because it denies nonmatching sites. Private-window permission is required even if you normally use ordinary windows. The installed service checks companion health and browser identity. This requirement is separate from Locked Mode and Hard Mode.

## Supported browser families

| Browsers | Companion | Minimum engine | Required private access |
|---|---|---|---|
| Chrome, Chrome Beta and Chrome Dev | Chromium Manifest V3 | Chromium 121 | Allow in incognito |
| Microsoft Edge | Chromium Manifest V3 | Chromium 121 | Allow in InPrivate |
| Firefox and Firefox Beta | Firefox Manifest V2 | Firefox 140 | Run in Private Windows: Allow |
| LibreWolf | Firefox Manifest V2 | Firefox-compatible 140 | Run in Private Windows: Allow |

The service checks the main browser executable identity and a trusted Windows publisher signature. LibreWolf also supports an unsigned installed build when its exact metadata, machine-wide installation registration and ordinary Gecko files agree under Program Files. An invalid signature or an unexpected signed publisher does not qualify for this fallback. Renaming a program to a supported filename does not make it accepted. This project targets Windows desktop browsers; Firefox Android is not a supported target. Browser updates and packaging differences still need installed validation.

Detected unsupported browsers are closed while website blocking is active. The detector uses process identity and browser metadata rather than pretending every custom executable can be identified as a browser. Remote browsing and administrator changes to the operating system remain outside this user-mode guarantee.

Browser identity helpers and extension messaging hosts are not browsing applications. For example, Edge's identity helper and Cold Turkey's native messaging host must not be closed merely because their metadata mentions a browser. The installed unsigned LibreWolf fallback trusts machine-wide administrator installation, so it does not establish a cryptographic publisher identity against an administrator who can replace that installation.

## What the 30-second guard does

When website blocking becomes active, supported running browsers have 30 seconds to show a working companion with private access. The deadline also applies when a supported browser is opened without its companion, private permission is revoked or a previously observed profile stops sending heartbeats. Missing heartbeats are timed from the last successful report. A healthy report from another profile does not cancel the failing profile's deadline.

After the deadline, the service terminates the browser and its verified descendants. This can discard unsaved work. Detected unsupported browsers are eligible for closure as soon as they are observed while blocking is active; they do not receive the supported-browser setup grace period. Process creation times are checked before termination to avoid acting on a reused PID.

There is no pause or override button for this requirement. Configure companions before activating website rules. The dashboard reports browser health and remaining setup time. Closing the FocusGuard desktop does not stop the guard.

The guard becomes inactive when no effective profile has an enabled website block or allow rule or website blocking is disabled in an editable app state. An active rule still requires browser protection even if an allowlist or permitted temporary exception allows a particular website.

### Browser profiles

Install the matching companion and grant private access in every profile you open. Chrome-family checks use open file paths belonging to verified browser processes to identify loaded profiles in that browser's user-data directory. An unused saved profile without the companion does not close a configured browser. The service checks enabled state, private permission and unrestricted website access for loaded profiles. Opening an unconfigured profile makes the browser noncompliant even when another profile is healthy. A newly detected compliance failure starts a 30-second grace period; an existing failure keeps its deadline. Unreadable profile data or unverifiable activity is reported as a verification failure.

Each companion stores an installation-local UUID in its profile and sends a heartbeat approximately every two seconds. The native host derives the browser PID from actual ancestor processes. The service independently verifies the installed host and ancestry. JavaScript cannot nominate a process to protect or close. Firefox-family checks use live profile heartbeats rather than Chrome's on-disk preference format.

The guard conservatively retains a previously observed profile's heartbeat requirement for the life of that browser process. If a profile that was sending heartbeats disappears without a clean browser restart, its stale heartbeat can still trigger closure. Fully exit the browser and reopen the configured profiles to clear that process lifetime. This prevents a lost companion connection from being mistaken for an unused profile.

The installed SYSTEM service owns both rule enforcement and the guard. Closing the FocusGuard window or choosing Exit does not stop that service. In the reported Chrome Beta case, the service was still running and closing the browser because the old saved-profile check found an unused `Profile 1`. Version 1.1.2 checks loaded profiles instead. If a browser still closes, inspect its guard reason and the popup's variant/connection status; keeping the desktop open is not a connection requirement.

## Set up Chrome, Beta, Dev or Edge

1. Install the matching production or test MSI and complete FocusGuard setup. Keep website profiles inactive during setup.
2. Open `chrome://extensions` in the desired Chrome channel or `edge://extensions` in Edge.
3. Enable Developer mode and choose **Load unpacked**.
4. Select `C:\Program Files\FocusGuard\browser-extension` or `C:\Program Files\FocusGuard-Test\browser-extension`. Use your chosen installation path if it differs. The production service accepts the companion only from its installed `browser-extension` folder: a copied or edited folder keeps the same extension ID, so it counts as missing protection while website rules are active.
5. Open the companion's Details page. Enable **Allow in incognito** or **Allow in InPrivate** and give it access to all sites.
6. Repeat this in every profile you will open while website protection is active.
7. Open the companion from the toolbar. Confirm a connected service and enabled private access. Check the app's browser health before activating website rules.

For development with a local test installation, load `build\compile-test\browser-extension` (created by `compile-fg\compile.bat`) or the `browser-extension` folder of your own test build directory. Its generated `manifest.json` uses the test identity. The repository's top-level `browser-extension` source directory has a production `manifest.json`, so loading that directory against only the test MSI cannot find its native host. Updating files elsewhere does not update an extension still loaded from an older folder. Reload the entry from its actual loaded folder and fully restart the browser after updating the app and companion.

The Chromium companion is unpacked source. It is not store-published or silently installed. Developer mode does not make it tamper-proof; the service detects missing or disabled protection while website blocks are active. Production also rejects a companion loaded from any folder other than the protected installation, and browsers started with `--load-extension` or `--disable-extensions-except` (with any `--`, `-` or `/` switch prefix). A browser configuration that refuses unpacked extensions needs a separately distributed approved companion to satisfy the guard.

### Native host not found or stuck Connecting

The popup shows **Test** or **Production** beside its native-host name. If Chrome or Edge reports **Specified native messaging host not found**, follow these checks:

1. Check Windows Installed apps for **FocusGuard** or **FocusGuard (Test Build)** and match that variant. Opening an EXE from a build folder does not register a native host.
2. Open the companion's Details page and compare its ID with the [identity table](#native-bridge-identities). A test installation needs `gfbphghbmacmlmhnjjgjjeghmnbmehae` and `com.focusguard.browser.test`. A production companion cannot connect to that test host.
3. Remove a mismatched or stale companion entry. Load the matching installed `browser-extension` directory or the current generated test directory above. Confirm that the companion version matches the installed app and that the ID is correct. Grant all-sites access and private-window permission in the newly loaded entry.
4. If the correct variant still reports a missing host, install or repair the matching current MSI when Hard Mode is inactive. Reopen the browser and check the popup again. FocusGuard does not ask the extension to create machine registry entries itself.
5. Confirm **Connected to FocusGuard** before activating website blocking. If the popup says **Connected - protection needs attention**, read the accompanying error and check the app's browser health; connectivity alone does not prove complete protection.

The earlier Chromium worker used top-level await, which Chrome rejects with **Service worker registration failed. Status code: 3**. Version 1.1.1 starts asynchronous work after registering its worker listeners. Reload the updated extension from its actual loaded folder and clear old Errors entries before checking for a new failure. The popup now bounds status requests and reports **Companion worker unavailable** instead of remaining at **Connecting** when the worker cannot answer. A missing native host is a separate installation/variant issue after the worker has started.

## Set up Firefox, Firefox Beta or LibreWolf

The MSI installs the native bridge and `browser-extension-firefox` source directory. Firefox release and Beta require a Mozilla-signed XPI for permanent installation. This repository does not contain signing credentials or an approved signed extension. [Mozilla signing requirements](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/)

For a temporary development test, open `about:debugging#/runtime/this-firefox`, select **Load Temporary Add-on** and choose `manifest.json` from the installed Firefox companion directory. In `about:addons`, open its details and set **Run in Private Windows** to **Allow**. Confirm the toolbar popup connects before activating rules. Temporary loading ends when the browser exits.

For permanent Firefox or Beta use, follow [Firefox packaging and signing](Firefox-signing.md). The repository provides an unsigned XPI packager, and `compile-fg\compile.bat -SignFirefox` signs it as an unlisted add-on on your own PC. Signing requires your Mozilla credentials and Mozilla acceptance. LibreWolf uses the Firefox companion, but its installed build and extension-loading behavior must be verified locally. FocusGuard does not change signature-enforcement preferences.

Current manifest names are **FocusGuard Browser Companion** and **FocusGuard Browser Companion - Test**. They omit Mozilla and Firefox trademarks from the add-on display name. If signing rejects an earlier name, regenerate the source/XPI before retrying; a stale `firefox-test-source` directory retains its old manifest. Version 1.1.2 packages retain the corrected names. Keep the add-on ID unchanged and use an unused version if Mozilla reports that the submitted version already exists. Correcting a name does not sign or approve the add-on.

## Native bridge identities

| Variant | Chromium extension ID | Firefox add-on ID | Native host name |
|---|---|---|---|
| Production | `pijfklmaobggppcbbflfmofaijdcnjgc` | `focusguard@focusguard.local` | `com.focusguard.browser` |
| Test | `gfbphghbmacmlmhnjjgjjeghmnbmehae` | `focusguard-test@focusguard.local` | `com.focusguard.browser.test` |

Registry entries under the Google Chrome, Microsoft Edge and Mozilla `NativeMessagingHosts` locations point to installed host manifests. Chrome-family manifests use allowed origins; Firefox manifests use allowed add-on IDs. The host forwards redacted browser policy snapshots, website decisions, blocked-event reports, health heartbeats, the block-page-message save request and a fixed set of website actions: add an exact-host or whole-domain block/allow rule, remove a website rule, start (never pause) a profile and create a profile. The service applies the desktop app's restrictions to each action. It exposes no password access, backups, settings, app rules or arbitrary service command. [Mozilla native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)

The Chromium IDs changed in version 1.1.20, when the companion also became a signed CRX. After upgrading, remove the old entry, load the installed `browser-extension` folder again and re-enable private-window access. If you publish the companion on the Chrome Web Store, set its store ID with `-DFOCUSGUARD_CHROME_STORE_ID=<id>` (or `ChromeStoreId=` in `compile-fg\paths.ini`); the native host and the guard then also accept that store-installed copy. See [Publishing](Publishing.md).

Use the companion matching the installed variant. Test and production identities are separate. Running both variants with active browser policy overlays means both services can enforce their own rules.

## Companion popup, manager and shortcuts

Both companions offer the same controls:

- **Toolbar popup**: shows whether the current website is blocked, allowed or unrestricted and which saved rules match it. Choose a profile and a scope (the site with its subdomains, a parent domain or the exact host), then **Block website** or **Allow website**. **Add any website** adds a rule for a typed address. The **Profiles** list shows each profile's state and starts an inactive one; **+ New profile** creates one. The block-page message editor and diagnostics are at the bottom.
- **Right-click menu**: **FocusGuard > Block this website**, **Block only this exact host**, **Allow this website** or **Block the linked website**. These use the quick-action profile, which is the profile last chosen in the popup or manager.
- **Keyboard shortcut**: <kbd>Alt</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd> blocks the current website in the quick-action profile. Change it at `chrome://extensions/shortcuts` or in Firefox's add-on shortcut settings.
- **Manager page** (popup > **Open full manager**, or the extension's Options): every profile's website rules with filtering, removal, single and bulk adding, copying, the quick-action profile and the block-page message.

The Windows service decides every change. New block rules and profile activation need unlocked settings. Allow rules and rule removal also wait while Hard Mode or a schedule is active, exactly as in the desktop app. Profiles are paused, scheduled and deleted only in the desktop app. Only the companion's own popup and manager pages can request changes; websites cannot.

## Website decisions and block pages

Both companions share Domain, Exact, Wildcard, constrained Regex, Category, IP and CIDR matching. **Domain** with `example.com` covers the root plus every subdomain and every path on those hosts. **Exact** with `example.com` covers every path on that hostname only; it leaves `www.example.com` outside the rule. A wildcard `*.example.com` covers subdomains without the bare root. No hostname rule singles out a URL path. Neither companion exposes a manual pause or override while locked/hard.

At least one enabled website allow rule makes its active profile allow-only. A matching allow wins over a block in that profile; every other HTTP/HTTPS hostname is denied. An empty or fully disabled allowlist does not enable allow-only mode. Every active profile must permit the hostname, so several allow-only profiles permit the intersection of their matches. Add several allowed sites to one profile to make them available together. Website and app allowlists remain separate.

This changes the exception-only behavior of older releases. Version 1.1.2 uses existing enabled allow rules restrictively without rewriting the saved rules. Review them before upgrading an active configuration. Internal browser setup pages and local companion pages remain available. An allowed site may require other sign-in or content-delivery domains; add those domains to the applicable allowlists. A hostname allow does not automatically allow unrelated resource hosts.

Chromium uses persistent dynamic `declarativeNetRequest` rules. A candidate navigation opens a local extension page for the exact current decision. A permitted hostname receives an exact-host permit limited to that tab and the page returns to the original address. Policy changes clear these permits. This avoids a broad browser allow rule defeating another profile's block. Large policies or expressions beyond Chrome's regex limits use a navigation-check fallback with limited embedded-resource coverage. [Chrome declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest)

Before returning an allowed page, Chromium prepares exact-host permits for up to 128 known allowed hosts from enabled domain, exact, IP and category entries. Each host must pass every active profile. This helps allowed sign-in and content domains load on their first request. An unlisted subdomain or a hostname described only by a wildcard/regex can still lose its first embedded request while its permit is prepared. Add that hostname explicitly to the applicable allowlists and reload the page if needed. Firefox can decide embedded requests before they continue.

### Incognito and InPrivate block pages

The Chromium manifest uses split private contexts so the local FocusGuard page can load inside incognito/InPrivate. Earlier spanning-context packages could show the extension ID with `ERR_BLOCKED_BY_CLIENT` instead of the block page because Chromium does not allow a spanning extension's packaged page in a private tab's main frame. Install the current matching app and companion, reload the extension and fully restart Chrome or Edge. Keep **Allow in incognito/InPrivate** enabled. [Chrome incognito manifest behavior](https://developer.chrome.com/docs/extensions/reference/manifest/incognito)

The normal companion context owns shared dynamic rules. The private context receives the same policy without competing to replace those rules. Both contexts share the profile's installation UUID and use separate session-permit ranges, so opening a private window does not create a false missing-profile heartbeat or remove the other context's permits. Policy changes invalidate permits across both contexts. Private navigation remains blocked under the same rules, but the companion does not record private-window block history.

Firefox uses a persistent Manifest V2 background page and blocking `webRequest`. Blocked embedded resources are cancelled directly. Main-frame requests needing a current decision wait for the native response before continuing. Firefox can return a Promise from this listener, so it does not need Chromium's per-tab permit workaround. [Firefox blocking request API](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/onBeforeRequest)

Both companions check main-frame navigation and sweep open HTTP/HTTPS tabs after policy changes. Block pages use sky blue and honor theme, timer, quote, profile-name and custom-message settings. Checks also help with cached pages, although downloaded media and service-worker behavior need live testing.

New website rules in the desktop default to **Domain**. Existing Exact rules keep their saved meaning. To cover all of Reddit, edit the rule to **Domain** with value `reddit.com` while settings are editable. This covers `www.reddit.com`, deeper subdomains and paths such as `/r/funny`.

Moving between blocked URLs can reuse the same extension document with a new fragment. Both companions read the current tab URL, refresh the displayed hostname and submit a new normal-window block report for that navigation. Repeated timer refreshes do not create new reports. Chromium also replaces a managed-policy error page when FocusGuard's current policy blocks that same URL; unrelated organization blocks are left alone.

If the connection drops, cached rules remain active while the service evaluates the missing heartbeat. Temporary exceptions expire from the last service time plus monotonic elapsed time. After a browser restart, temporary exceptions are discarded until reconnection. An outage cannot supply new schedule transitions; cached rules are temporary fallback rather than a replacement for a connected service.

### Custom block-page message

Open the companion's toolbar popup, enter text in **Block-page message** and choose **Save message**. The field accepts up to 1000 characters. An empty value clears the custom message. This is the same global message as the desktop's website block-page setting, so it applies across profiles and companion families using that installed variant. It is rendered as text and cannot execute HTML or scripts.

Saving requires a connected current service with editable configuration: Hard Mode and Locked Mode must be inactive and no schedule may currently be active, including its configured grace/break period. A manually activated profile alone does not prevent saving. The service checks these conditions again when the request arrives. The popup disables editing while disconnected or protected and reports a failed save rather than assuming success.

The native bridge accepts only the message field for this operation. It cannot use this route to change website rules, private-access requirements or other settings. Install the current app and companion together; an older native host can reject the new message-save command.

## Managed Chrome and Edge policies

The service adds owned `URLBlocklist` entries and safe `URLAllowlist` exceptions as another hostname layer before VPN/proxy routing. Exact-host and suffix patterns differ. Representable allow-only lists use HTTP/HTTPS denial plus the combined permitted hostname regions. Browser setup and companion pages stay outside that broad website denial. Complex patterns or profile combinations that managed policies cannot represent faithfully use a limited fallback and require the companion for the full decision. [Chrome URL policy matching](https://support.google.com/chrome/a/answer/9942583?hl=en)

FocusGuard journals its own values and preserves unrelated administrator policies. It avoids exceptions that would relax an independent blocklist. Existing independent allowlists may still affect enforcement and are reported as conflicts. Inspect `chrome://policy` or `edge://policy` and request a reload when testing. Refresh is not instantaneous.

**Block incognito extra** additionally disables creation of Chrome incognito and Edge InPrivate sessions while browser blocks are active. It does not replace mandatory private permission. Leaving it off still requires each companion to be allowed in private windows. It does not disable Firefox private windows.

## Network fallback and statistics

WFP covers IPv4/IPv6 destinations and CIDR ranges. Known domains are periodically resolved. Shared addresses can serve allowed and blocked sites, so an address block can affect an allowed host. Wildcard/regex address enforcement does not discover every hostname.

A hostname allowlist does not turn WFP into a deny-all rule for Windows network traffic. Such a rule would also interrupt allowed sites and unrelated services because an address does not reliably identify one hostname. Browser companions enforce website allow-only decisions before routing. Explicit IP/CIDR block rules still apply at the network layer and may require adjustment when an allowed site shares a blocked address. The hosts-file fallback cannot represent every non-allowed hostname.

The hosts-file fallback owns a marked FocusGuard section and preserves unrelated content. It covers known names through the Windows resolver. It does not intercept DNS packets, override every browser resolver or make a proxy resolve locally. WFP queries bypass FocusGuard's own hosts entries.

Normal-window companion reports are stored under hostnames after a current service decision confirms the block. Companions omit private-window block-history reports. WFP telemetry records destination-IP drops without knowing which browsing mode caused them. Events can overlap and are not unique page visits. Managed policies may show the browser's error page before a companion report is produced.

[Last 24 hours statistics](Home.md#statistics-and-activity) uses retained events. Website logging must be enabled to collect them. An offline block may have no service statistic and earlier visits cannot be reconstructed. Companions send hostnames rather than URL paths, query strings or page content. There is no remote analytics endpoint.

## Limits and acceptance testing

- The guard closes detected unprotected browsers. It cannot prove every custom executable or remote browsing method is covered.
- Chromium can block the first request for a policy-allowed embedded resource before its exact-host permit is installed. Reloading may be needed. A form redirected through a candidate page can require resubmission because its POST body is not replayed.
- Firefox permanent installation depends on an approved signed XPI. Local lint and source tests do not imply Mozilla approval.
- Existing connections, downloaded content, browser caches and service workers need live testing with the target browser and VPN.
- Signature verification or profile inspection can fail for a browser that looks supported. The dashboard reports the problem rather than treating it as protected.
- Administrator ownership/debug privileges, kernel changes and offline recovery access remain outside user-mode tamper protection.

Use a disposable Windows VM to check ordinary/private windows, every loaded profile, each listed browser channel, VPN off/on, a VPN extension, pre-opened tabs, browser restart, lost companion connection and intersecting allow-only profiles. Include an unused saved profile without the companion and confirm it does not close a configured browser. Fully exit the desktop and confirm service website/app enforcement continues. Confirm the visible block, companion status and service countdown. Automated matcher and state tests do not replace installed checks.
