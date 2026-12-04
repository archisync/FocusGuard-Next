# Firefox companion packaging and signing

[Return to browser blocking](Browser.md) · `compile-fg\compile.bat` runs this packager for you; `compile.bat -SignFirefox` also signs it (see [Publishing](Publishing.md)).

The repository includes Firefox-family companion source and an unsigned XPI packager. It does not include a Mozilla signature or signing credentials. Firefox release and Firefox Beta require Mozilla-signed add-ons for permanent installation. Unlisted signing supports private distribution without a public AMO listing. [Mozilla signing requirements](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/)

## Build or test without signing credentials

Run this from the repository with Python 3.10 or newer:

```powershell
python scripts/package-firefox.py --variant test --version 1.1.20 --output build-firefox
```

The output includes `firefox-test-source` and `FocusGuard-Firefox-test-1.1.20-unsigned.xpi` (use the version you are building). Use `--variant prod` for the production installation. The packager copies the canonical Chromium policy module into the Firefox package and uses fixed ZIP timestamps. The two add-on IDs stay separate:

| Variant | Firefox add-on ID |
|---|---|
| Production | `focusguard@focusguard.local` |
| Test | `focusguard-test@focusguard.local` |

For development, open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on** and select the source `manifest.json`. Temporary loading lasts until the browser exits. The matching MSI must be installed for native messaging. Enable **Run in Private Windows** in the add-on details and confirm the companion reports a connected service. LibreWolf uses the Firefox WebExtension implementation, but its packaging and local preferences still require an installed acceptance test. No signing preference is changed by this project.

The desktop service can close a supported browser after its configured companion/private-access deadline. Complete companion setup before activating website rules for an installed acceptance test.

## Optional local signing

Signing runs on your own PC; the repository has no GitHub workflows. `compile-fg\compile.bat -SignFirefox` uploads the production companion to Mozilla for unlisted signing and saves the signed XPI next to the unsigned one. It does not publish a public add-on listing or install an extension on this computer.

1. Create an AMO developer account and obtain its [API credentials](https://addons.mozilla.org/en-US/developers/addon/api/key/).
2. Store them with `compile-fg\save-secret.ps1 -Amo`, which encrypts them for your Windows account outside the repository (see [compile-fg/README.md](../../compile-fg/README.md)).
3. Review the companion source. Every compile with changes raises the version, so each submission uses a version Mozilla has not seen.
4. Run `compile-fg\compile.bat -SignFirefox` (add `-NoBump` to sign the current version).
5. Install the signed file from the browser add-on manager only after the command reports success.

Signing uses Node.js 24 and Mozilla `web-ext`. Credentials are passed through environment variables for the signing step only and are never committed or printed. Mozilla may require review, reject a submission or take longer than the signing wait period. A successful local build or lint does not mean Mozilla has approved the extension. [Mozilla web-ext signing command](https://extensionworkshop.com/documentation/develop/web-ext-command-reference/#web-ext-sign)

### Retry a rejected name

The manifest display names are **FocusGuard Browser Companion** and **FocusGuard Browser Companion - Test**. Earlier packages included Firefox in the display name and were rejected by the signing endpoint. The current names use FocusGuard branding only. Browser compatibility remains in the description and documentation. [Mozilla trademark guidelines](https://www.mozilla.org/en-US/foundation/trademarks/policy/)

Regenerate the package from current source before retrying. Signing a stale `firefox-test-source` directory resubmits its old name. Keep the add-on ID unchanged and choose an unused version if Mozilla says the previous version already exists. An unsigned XPI filename may contain Firefox; the submitted manifest's `name` is the field corrected here.

For a local signing run, use Node.js 24 explicitly. From the repository root, the local tools used for validation can be invoked as follows after configuring credentials through the `WEB_EXT_API_KEY` and `WEB_EXT_API_SECRET` environment variables:

```powershell
& '../../tools/node-v24.21.0-win-x64/node.exe' '../../tools/web-ext/node_modules/web-ext/bin/web-ext.js' sign `
  --channel unlisted --source-dir 'build-firefox/firefox-test-source' `
  --artifacts-dir 'build-firefox/signed' --no-config-discovery --no-input
```

Those tool paths point to the shared local build tools folder (`<projects root>/tools`, two levels above the repository) and are not included in the repository. Use your Node.js 24 and web-ext installation paths on another machine, or let `compile.bat -SignFirefox` find them. Do not paste credentials into the command or commit them to the repository.

## Data handling and review

The Firefox package requires Firefox 140 or newer and declares browsing activity because native messaging sends website hostnames to the local Windows service. It sends no URL paths, queries, page content, passwords or remote analytics. Normal-window blocked hostnames may enter the app's local statistics when website logging is enabled. The companion does not report blocked-history events from private windows.

An installation-local browser-profile UUID and the current private-window permission are sent to the native host so the desktop service can enforce companion availability. The host derives the browser process identity from its real ancestor processes. JavaScript cannot choose a PID. This heartbeat is operational data for the requested protection feature. Mozilla's current rules also cover native messaging and distinguish browsing data from technical data, so this behavior and its effect on browser availability must be reviewed before claiming AMO acceptance. No signed or reviewer-approved build has been produced. [Firefox data-consent requirements](https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/), [Mozilla add-on policies](https://extensionworkshop.com/documentation/publish/add-on-policies/)
