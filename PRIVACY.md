# FocusGuard privacy policy

FocusGuard (the Windows app and its Chrome, Edge, Firefox and LibreWolf companions) does not collect, transmit, sell or share personal data.

## What the browser companion reads

To decide whether a page is allowed, the companion reads the address (URL) of each page you open. It also reads the address of the current tab when you use the popup, the right-click menu or the keyboard shortcut.

## Where that data goes

The addresses are sent only to the FocusGuard service running on the same computer, through the browser's native-messaging channel. No data is sent to the developer or to any server.

- The service compares the address with your own rules.
- When counting is enabled in the app, the service counts blocked hostnames in a local database (`%ProgramData%\FocusGuard`).

## Other local data

The companion stores only small settings in the browser's local extension storage: your chosen quick-action profile and the connection state.

The desktop app keeps your profiles, rules, schedules and statistics in local files under `%ProgramData%\FocusGuard`. You can export them as a backup or delete them by uninstalling.

## Network access

FocusGuard has no telemetry, analytics, advertising or update checks. It makes no network requests of its own. Its firewall and browser-policy features only restrict traffic.

## Contact

Open an issue in this project's GitHub repository for questions about this policy.
