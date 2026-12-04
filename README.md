<div align="center">

<img src="browser-extension/icon128.png" width="96" alt="FocusGuard logo">

# FocusGuard

**Native focus protection for Windows. Block distracting websites and apps on a schedule. You can't argue your way past it.**

![Windows 10 1903+ and 11](https://img.shields.io/badge/Windows-10%201903%2B%20%7C%2011-0284C7?logo=windows&logoColor=white)
![C++20](https://img.shields.io/badge/C%2B%2B-20-0284C7?logo=cplusplus&logoColor=white)
![Native Win32](https://img.shields.io/badge/UI-native%20Win32-0284C7)
![Offline](https://img.shields.io/badge/telemetry-none-059669)
![Browsers](https://img.shields.io/badge/browsers-Chrome%20%C2%B7%20Edge%20%C2%B7%20Firefox-0284C7)
[![License: PolyForm Strict 1.0.0](https://img.shields.io/badge/license-PolyForm%20Strict%201.0.0-64748B)](LICENSE.md)
![Actively maintained](https://img.shields.io/badge/maintained-yes-059669)
[![GitHub stars](https://img.shields.io/github/stars/archisync/FocusGuard-Next?style=flat&logo=github&label=stars&color=F59E0B)](https://github.com/archisync/FocusGuard-Next/stargazers)

[Features](#features) · [Screenshots](#screenshots) · [Install](#install) · [How it works](#how-it-works) · [Build](#build-from-source) · [Docs](#documentation) · [Support](#support-and-maintenance) · [License](#license)

<img src="docs/images/light-profiles.png" width="860" alt="FocusGuard profiles page in the light theme">

</div>

---

FocusGuard is a C++20 focus manager for x64 Windows. Enforcement lives in a **SYSTEM service**, not the window you can close. Website rules apply **before VPN and proxy routing**. Locked and Hard Mode have **no pause button**. The desktop app is plain Win32 and COMCTL with custom flat painting. It has no web runtime, no .NET and no WinUI, so it starts instantly and stays small.

Everything stays on your machine. FocusGuard has no account, no cloud and no telemetry. The only optional network request is an update check, which is off by default. See [PRIVACY.md](PRIVACY.md).

> [!NOTE]
> **FocusGuard is actively maintained.** New versions ship on the [Releases](https://github.com/archisync/FocusGuard-Next/releases) page, and the optional in-app update check tells you when one is out. If FocusGuard helps you focus, please **⭐ star this repository**. It helps other people find it and keeps the project going.

## Features

<table>
<tr>
<td width="50%" valign="top">

### 🧭 Profiles and rules
- Separate **website** and **app** blocklists and allow-only lists per profile.
- Domain, exact, wildcard, regex, IP and CIDR website rules.
- Several active profiles combine. Every active profile must permit a target, and blocking always wins.
- Bulk add, `.txt` import, categories and a rule tester.

</td>
<td width="50%" valign="top">

### 🗓️ Schedules
- One schedule can drive several profiles.
- Multiple daily time windows, overnight periods and `00:00-24:00` full days.
- Grace intervals and optional work/break cycles.
- A week view shows what runs when.

</td>
</tr>
<tr>
<td valign="top">

### 🔒 Commitment that holds
- **Hard Mode** with day/hour/minute inputs and a live countdown.
- **Locked Mode** protects settings behind your password.
- No override in either mode, including in test builds. The service rejects bypass requests.
- Installation-folder permissions, file guards, integrity checks and service recovery.

</td>
<td valign="top">

### 🌐 Browser companions
- Chromium (Manifest V3) and Firefox-family companions block by hostname **before VPN/proxy routing**.
- Block or allow the current site from the popup, the right-click menu or <kbd>Alt</kbd>+<kbd>Shift</kbd>+<kbd>B</kbd>.
- A full manager page lets you add sites, remove rules and start or create profiles.
- Mandatory private-window checks with a 30-second grace period.

</td>
</tr>
<tr>
<td valign="top">

### 📊 Insight
- Statistics for the last 24 hours (rolling), plus hourly and daily summaries.
- Top blocked websites and apps.
- A searchable activity log with CSV export.

</td>
<td valign="top">

### 🎨 A desktop app that feels modern
- Light and dark themes that follow Windows, with a sky-blue accent.
- Flat buttons, toggle switches, owner-drawn drop-downs and menus with icons, and keyboard-first navigation.
- Tray mode, notifications and portable or encrypted backups.
- Opt-in update check (**Help > Check for updates**). It only links to the release page and never installs anything by itself.

</td>
</tr>
</table>

## Screenshots

<table>
<tr>
<td><img src="docs/images/dark-profile-websites.png" alt="Website rules in the dark theme"></td>
<td><img src="docs/images/light-schedules.png" alt="Schedules week view"></td>
</tr>
<tr>
<td align="center"><sub>Website blocklist and allowlist (dark)</sub></td>
<td align="center"><sub>Schedules with a week view</sub></td>
</tr>
<tr>
<td><img src="docs/images/light-statistics.png" alt="Statistics page"></td>
<td><img src="docs/images/dark-activity.png" alt="Activity log in the dark theme"></td>
</tr>
<tr>
<td align="center"><sub>Statistics</sub></td>
<td align="center"><sub>Activity log (dark)</sub></td>
</tr>
<tr>
<td><img src="docs/images/light-dialog.png" alt="Add website rule dialog"></td>
<td><img src="docs/images/dark-schedule-dialog.png" alt="Edit schedule dialog in the dark theme"></td>
</tr>
<tr>
<td align="center"><sub>Rule dialog</sub></td>
<td align="center"><sub>Schedule dialog (dark)</sub></td>
</tr>
</table>

## Install

1. **Download** the MSI from the [Releases](../../releases) page.
2. **Verify** it against `SHA256SUMS.txt` from the same release:
   ```powershell
   Get-FileHash .\FocusGuard-<version>-Setup.msi -Algorithm SHA256
   ```
3. **Run the MSI** as the Windows account that will manage FocusGuard, and approve elevation. When it finishes, it asks whether to open FocusGuard. When you upgrade, a running FocusGuard restarts into the new version by itself.
4. **Choose a password** in FocusGuard (at least 8 characters). You can also open the app later from the Start menu.

   > [!WARNING]
   > There is no password recovery. The optional hint is stored as plain text.
5. **Set up your browsers** before you activate website rules. See the [browser guide](docs/wiki/Browser.md). Supported browsers: Chrome, Chrome Beta, Chrome Dev, Edge, Firefox, Firefox Beta and LibreWolf.

> [!TIP]
> For a split day, create **one** schedule with `09:00-17:00` and `19:00-22:00` and check every profile it should start.

<details>
<summary><b>Allowlists: read before upgrading from a version older than 1.1.2</b></summary>

An enabled website allowlist permits **only** matching websites for that profile. An enabled app allowlist permits only matching applications. FocusGuard and protected Windows processes are always exempt. The two lists are separate: allowing a website does not allow its browser through an app allowlist. Empty lists and disabled allow rules do not turn on allow-only mode.

Before 1.1.2, allow rules were exceptions to the blocklist. Existing enabled allow rules become restrictive as soon as their profiles are active. See the [allowlist examples](docs/wiki/Home.md#profiles-and-rule-decisions).
</details>

<details>
<summary><b>Browser companion notes</b></summary>

- Match the companion variant to the installed MSI. For the test build, load `%ProgramFiles%\FocusGuard-Test\browser-extension`.
- The Chromium companion IDs changed in 1.1.20. Remove the old unpacked companion, load the installed folder again and re-enable private access.
- For Firefox, Firefox Beta, and LibreWolf, install the Mozilla-signed XPI that matches your Windows installer. In `about:addons`, use **Install Add-on From File** and allow the companion to run in private windows. See the [browser setup guide](docs/wiki/Browser.md#set-up-firefox-firefox-beta-or-librewolf).
- The app never silently grants an extension private-browsing access. It checks for that permission and closes a non-compliant supported browser after the grace period. Known unsupported browsers are blocked while website protection is active.
- New block rules and profile starts from the browser need unlocked settings. Allow rules and rule removal also wait until Hard Mode and schedules end.
</details>

## How it works

```mermaid
flowchart LR
    UI["Desktop app<br/>(Win32, user session)"] -- "authenticated named pipe" --> SVC
    EXT["Browser companion<br/>(Chromium / Firefox)"] -- "native messaging" --> HOST["Native host"] --> SVC
    subgraph SYSTEM["SYSTEM services"]
        SVC["FocusGuard service<br/>policy engine · SQLite"]
        WD["Watchdog"]
    end
    SVC --> WFP["WFP filters<br/>IP / CIDR"]
    SVC --> POL["Browser policies<br/>+ browser guard"]
    SVC --> APP["App monitor<br/>WMI + polling"]
    SVC --> HOSTS["Owned hosts section"]
    WD -. restarts .-> SVC
```

- **Browser layer:** browser policies and the companion block by hostname before supported VPN or proxy routing.
- **Network layer:** WFP drops IPv4/IPv6 addresses and CIDR ranges. An optional owned hosts-file section covers known names through the Windows resolver.
- **App layer:** WMI process events plus polling close blocked applications.
- **No TLS interception:** FocusGuard installs no root certificate and no kernel redirect driver.

<details>
<summary><b>Honest limits</b></summary>

Browser policies may refresh late. Large or complex Chromium rule sets can fall back to blocking navigation only. Shared IP hosting can cause collateral network blocks. Website statistics count enforcement events (navigation blocks and IP drops), not unique page visits. An unidentified custom browser, a privileged machine owner, kernel access or offline recovery access is outside any zero-loophole guarantee. The app reports the real status of every layer and any errors.
</details>

## Removal and data

Uninstall from the app or from **Windows Settings > Apps** whenever Hard Mode is inactive. No FocusGuard password is needed, and Locked Mode or an ordinary active schedule doesn't block removal. The installer restores owned browser policies, removes its hosts section and releases file guards first.

Data lives in `%ProgramData%\FocusGuard` (`FocusGuard-Test` for test builds). Export a portable `.fgbak` before upgrading. Automatic `.fgauto` archives only restore on the original Windows installation.

## Build from source

### One-click release: `compile-fg\compile.bat`

No Visual Studio needed. On first run the script finds CMake, Ninja, llvm-mingw, WiX 4, Node.js 24 and Python 3. It saves their paths to `compile-fg\paths.ini`, which is git-ignored. It then builds, tests and packages everything into a version folder:

| Output | What it is |
|---|---|
| `FocusGuard-<v>-Setup.msi` · `FocusGuard-Test-<v>-Setup.msi` | Production and test installers |
| `FocusGuard-Chromium-<v>.crx` · `…-Test-<v>.crx` | Signed Chromium companions (CRX3) |
| `FocusGuard-Firefox-<v>.xpi` · `…-Test-…` | Firefox companions. `Mozilla.txt` enables automatic Mozilla signing for both variants. |
| `SHA256SUMS.txt` · `README.txt` · `RELEASE-NOTES.md` | Checksums and release notes for the final packages |

Versions are `1.1.x`. When any tracked source file has changed since the last successful compile, `x` is raised automatically. Options: `-NoBump`, `-Bump`, `-SkipTests`, `-ProdOnly`, `-TestOnly`, `-NoExtensions`, `-SignFirefox` and `-Redetect`. Details are in [compile-fg/README.md](compile-fg/README.md).

> [!IMPORTANT]
> Signing keys live **outside** the repository in `%USERPROFILE%\.focusguard-signing`. Back that folder up: the Chromium companion ID is derived from `chrome-prod.pem`. See [Publishing](docs/wiki/Publishing.md) for code signing and store setup.

### Visual Studio 2022

Install the **Desktop development with C++** workload, a Windows SDK and CMake 3.25+. C++ dependencies are vendored.

```powershell
cmake --preset test-release "-DFOCUSGUARD_NODE24=C:/path/to/node24/node.exe"
cmake --build --preset test-release
ctest --preset test-release
```

Use the `windows-release` preset for production.

### Releases

Releases are built and tested locally with `compile-fg\compile.bat` and uploaded to GitHub by hand; the repository runs no GitHub Actions. Tag the commit as `v<version>`, then attach the files from `compile-fg\<version>\`, including `SHA256SUMS.txt`. See the [release checklist](docs/wiki/Publishing.md#release-checklist).

Unit tests and installer smoke checks never install services, change machine policies or close your programs. See [implementation and verification](docs/IMPLEMENTATION.md).

## Support and maintenance

FocusGuard is actively maintained: bugs are fixed, Windows and browser changes are tracked, and new features are added over time.

- **Found a bug or have an idea?** Open an [issue](https://github.com/archisync/FocusGuard-Next/issues). Include your Windows version, FocusGuard version and browser.
- **Want to know when a new version is out?** Turn on the update check in Settings > General, or choose **Watch > Custom > Releases** at the top of the repository page.
- **Like FocusGuard?** [⭐ Star the repository](https://github.com/archisync/FocusGuard-Next). It's free, takes one click and helps more people discover it.

## License

FocusGuard is **source-available**, not open source: it uses the [PolyForm Strict License 1.0.0](LICENSE.md). You may read the code and use the app for personal or other non-commercial purposes. Modifying it, reusing the code, redistributing it and commercial use are not allowed without written permission from the repository owner. Contact [archisync on GitHub](https://github.com/archisync) for commercial or other uses. Third-party components keep their own licenses ([notices](THIRD_PARTY_NOTICES.md)).

## Documentation

| Guide | Covers |
|---|---|
| [User guide](docs/wiki/Home.md) | Daily use, profiles, rule types, schedules, Hard Mode |
| [Settings reference](docs/wiki/Settings.md) | Every setting and what it does |
| [Browser setup and VPNs](docs/wiki/Browser.md) | Companions, private windows, the browser guard |
| [Firefox signing](docs/wiki/Firefox-signing.md) | Packaging and signing the XPI |
| [Publishing](docs/wiki/Publishing.md) | Code-signing certificates, release verification, store listings |
| [Implementation](docs/IMPLEMENTATION.md) · [Contract](docs/CONTRACT.md) · [Validation](docs/VALIDATION.md) | Internals and test coverage |

## Source layout

```text
src/main           Native desktop app, dialogs, tray, notifications
src/service        WFP, browser policies and guard, app monitor, backups, protection
src/shared         SQLite policy engine, scheduling, cryptography, authenticated IPC
src/browser_host   Native messaging bridge for the companions
src/watchdog       Service recovery
src/helper         Session observation
src/proxy          Local block-page preview
browser-extension*  Chromium and Firefox companions
installer, cmake   WiX packaging and integrity assets
compile-fg         One-click release pipeline
tests              Core, backups, browser rules and guard, HTTP, UI, assets, MSI
```

---

<div align="center">

**If FocusGuard helps you, [give it a ⭐ on GitHub](https://github.com/archisync/FocusGuard-Next). Thank you!**

<sub>Less noise. More intention. · <a href="LICENSE.md">License</a> · Third-party components: <a href="THIRD_PARTY_NOTICES.md">notices</a> · <a href="PRIVACY.md">Privacy</a></sub>
</div>
