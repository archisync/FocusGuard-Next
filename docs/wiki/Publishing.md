# Publishing, signing and store listings

[Return to the wiki home](Home.md)

This page explains how to prove that a FocusGuard download really comes from you:

1. Authenticode-sign the Windows programs and MSIs.
2. Publish checksums with each GitHub release you upload.
3. List the browser companions on the Chrome Web Store and on addons.mozilla.org (AMO).

Every step is optional, and the project builds and runs without any of them. Store fees, eligibility rules and review policies change often. Check the linked pages before you pay for anything.

## Keys and secrets: what lives where

| Item | Location | In git? |
|---|---|---|
| Chromium companion keys `chrome-prod.pem`, `chrome-test.pem` | `%USERPROFILE%\.focusguard-signing\` | **Never** |
| AMO API credentials, code-signing PFX password (DPAPI-encrypted) | `%USERPROFILE%\.focusguard-signing\*.dpapi` | **Never** |
| Code-signing certificate | Windows certificate store, hardware token, cloud HSM or a `.pfx` outside the repo | **Never** |
| Tool paths, store ID, certificate thumbprint | `compile-fg\paths.ini` | No (ignored) |
| Public keys of the Chromium companions | `"key"` in `browser-extension/manifest*.json` | Yes (public by design) |

**Back up `%USERPROFILE%\.focusguard-signing`**, for example to an encrypted USB drive or a password manager. The unpacked/CRX Chromium companion ID is derived from `chrome-prod.pem`. If you lose that key you cannot sign a CRX with the same ID, and every user must reload the companion and re-grant private access, as happened in 1.1.20. The `.dpapi` files can be decrypted only by your Windows account on that PC, so also keep the original AMO credentials and certificate password in a password manager.

`.gitignore` blocks `*.pem`, `*.pfx`, `*.p12`, `*.key`, `*.dpapi`, `.env*`, build folders and `compile-fg\<version>\` outputs. Before every push, run `git status` and check that it lists no keys or binaries.

## 1. Windows code signing (Authenticode)

A signature shows your verified name in the UAC prompt and in **Properties > Digital Signatures**. It also proves the file was not modified after signing. Microsoft SmartScreen still builds *reputation* per certificate and file, so a new certificate can show a "Windows protected your PC" warning until enough people have downloaded the release. No certificate type skips that step any more.

### Choosing a certificate

| Option | Cost (approx.) | Shows as publisher | Notes |
|---|---|---|---|
| **Self-signed** (`compile-fg\new-test-certificate.ps1`) | Free | Your name, but **untrusted** | Use it only to test the signing pipeline. Other PCs treat it as unsigned or untrusted. |
| **SignPath Foundation** ([signpath.org](https://signpath.org)) | Free for qualifying open-source projects | "SignPath Foundation" | Signs only builds from a public CI system that SignPath connects to. This repository builds releases locally with `compile.bat`, so it would need a CI workflow added first. The project must have an OSI license and must follow their code-of-conduct rules. |
| **Certum Open Source Code Signing** ([certum.store](https://shop.certum.eu)) | Low annual fee | "Open Source Developer, *your name*" | For individuals who publish open-source software. Requires an identity check. The key is on a smart card or in Certum's SimplySign cloud. SimplySign Desktop places the certificate in `CurrentUser\My`, so its thumbprint works in `paths.ini`. |
| **Azure Artifact Signing** (formerly Trusted Signing) ([learn.microsoft.com](https://learn.microsoft.com/azure/trusted-signing/)) | Monthly subscription | Your verified name or company | Cheap and well supported by signtool. Availability for individuals is limited to certain countries, so check eligibility first. |
| **Commercial OV/EV certificate** (DigiCert, Sectigo, GlobalSign, SSL.com…) | Highest | Your name or company | Since 2023 the private key must live on a hardware token or cloud HSM, so a plain `.pfx` file is no longer issued. EV no longer gives instant SmartScreen reputation. |

FocusGuard uses the [PolyForm Strict License](../../LICENSE.md), which is source-available but not an OSI-approved open-source license. That rules out **SignPath Foundation** and **Certum Open Source**, which both require an open-source license. For a solo author the practical choices are a standard **Certum** code-signing certificate or **Azure Artifact Signing** (if it is available in your country); a company can also use a commercial OV certificate.

### Signing with compile.bat

`compile.ps1` signs all six programs and both MSIs with `signtool` and a SHA-256 RFC 3161 timestamp when `compile-fg\paths.ini` contains one of these entries:

```ini
; certificate in the Windows store (also hardware tokens and SimplySign):
SignCertThumbprint=0123456789ABCDEF0123456789ABCDEF01234567
; or a PFX file outside the repository:
SignPfx=C:\Users\you\.focusguard-signing\codesign.pfx
TimestampUrl=http://timestamp.digicert.com
```

For a PFX, store its password once with `save-secret.ps1`:

```powershell
powershell -ExecutionPolicy Bypass -File compile-fg\save-secret.ps1 -CodeSignPassword
```

After signing the programs, the script regenerates `integrity.json` so the service's integrity check matches the signed files. It then signs the MSI. Check the result with:

```powershell
Get-AuthenticodeSignature .\compile-fg\1.1.20\FocusGuard-1.1.20-Setup.msi | Format-List
```

To try the pipeline without buying anything, run `compile-fg\new-test-certificate.ps1`, put the printed thumbprint in `paths.ini` and compile. Remove the test certificate afterwards, and never publish files signed with it.

Azure Artifact Signing uses its own signtool dlib (`/dlib Azure.CodeSigning.Dlib.dll /dmdf metadata.json`) instead of a thumbprint. If you choose it, add those arguments to the `Invoke-Sign` function in `compile.ps1`.

## 2. Checksums and GitHub releases

Releases are built locally. Each successful compile writes `SHA256SUMS.txt` and `RELEASE-NOTES.md` next to the final packages. Upload it together with the MSIs and companions so users can compare:

```powershell
Get-FileHash .\FocusGuard-1.1.21-Setup.msi -Algorithm SHA256
```

Create the release from the version folder with the GitHub web page (**Releases > Draft a new release**) or with the GitHub CLI:

```powershell
git tag v1.1.21
git push origin main v1.1.21
gh release create v1.1.21 --title "FocusGuard 1.1.21" --notes-file compile-fg\1.1.21\README.txt (Get-ChildItem compile-fg\1.1.21\* -Exclude README.txt).FullName
```

Upload the production files for normal users. The test MSI and test companions are for testing; leave them out or label them clearly.

### How users can verify a download

- **Signature**: right-click the MSI > **Properties > Digital Signatures** and confirm that your name appears (once you have a real certificate).
- **Checksum**: compare `Get-FileHash` with `SHA256SUMS.txt` from the release page.

Also consider enabling **commit signing** (GitHub > Settings > SSH and GPG keys > *Signing key*) so your commits and tags show **Verified**.

## 3. Chrome Web Store

### Why list it

A store install updates automatically, is verified by Chrome and survives Chrome's restrictions on off-store extensions. On Windows, Chrome and Edge refuse to install a `.crx` from outside a store unless it is pushed by enterprise policy. Without a store listing, users must load the installed `browser-extension` folder unpacked, as the [browser guide](Browser.md) describes.

### One-time setup

1. Sign in at the [Chrome Web Store developer dashboard](https://chrome.google.com/webstore/devconsole) with the Google account you want to publish under. Enable 2-step verification on it.
2. Pay the **one-time US$5 registration fee** and accept the developer agreement.
3. Under **Account**, fill in the publisher name and contact email, and verify the email.
4. Complete the **trader / non-trader** declaration required for the EU. A free hobby project is usually *non-trader*.
5. Optional but recommended: **verify your website**. In the dashboard, add a site you own and prove ownership through Google Search Console. The listing then shows your verified domain, which is how the store "validates" you as the publisher.

### Each release

1. For a separate store submission, run `compile-fg\compile.bat`, then use `node compile-fg/pack-extension.mjs store build/compile-stage/chrome-prod build/FocusGuard-WebStore.zip` from the repository root. This creates a store upload with the production manifest's `"key"` field removed.
2. For the first release: **New item** > upload the zip. For later releases: open the item > **Package > Upload new package**.
3. **Store listing**:
   - a description that says the extension works only together with the FocusGuard Windows app (link the GitHub releases page);
   - the 128×128 icon (`resources/icons`);
   - at least one 1280×800 or 640×400 screenshot of the popup or block page;
   - category *Productivity*.
4. **Privacy practices** tab. Reviewers read this carefully because the extension uses broad permissions.
   - *Single purpose*: "Blocks websites according to the user's FocusGuard rules from the FocusGuard Windows app, including in private windows and through VPNs/proxies."
   - Permission justifications:
     - `nativeMessaging`: talks only to the locally installed FocusGuard service.
     - `declarativeNetRequest`, `webRequest`, `webNavigation`, host permissions: check each navigation against the user's own rules and show the block page.
     - `tabs`: read the current tab's address for the popup and redirect blocked tabs.
     - `storage`: remember the quick-action profile and connection state.
     - `contextMenus`: the right-click "Block this website" actions.
     - `alarms`: reconnect and send health heartbeats to the local service.
   - *Remote code*: **No**.
   - *Data usage*: the companion reads the addresses of pages you visit (web history) but sends them only to the FocusGuard program on the same PC, never to any server. Answer the disclosure form accordingly and certify the Limited Use policy.
   - Publish a short **privacy policy** stating this, for example `PRIVACY.md` in the repository, and link it.
5. **Distribution**: choose *Public* (or *Unlisted* to share the link only), then **Submit for review**. The first review of an extension that uses `nativeMessaging` and all-site access can take from several days to a few weeks.
6. After approval, copy the item's 32-letter **ID** from the dashboard URL and put it in `compile-fg\paths.ini`:

   ```ini
   ChromeStoreId=abcdefghijklmnopabcdefghijklmnop
   ```

   Visual Studio builds use `-DFOCUSGUARD_CHROME_STORE_ID=<id>` instead. Rebuild. The native host and the browser guard now accept the store copy as well as the unpacked or CRX copy. Store-installed copies are content-verified by Chrome, so they are not pinned to the installation folder. Users can then install from the store, enable **Allow in Incognito**, and keep automatic updates.

Microsoft Edge has its own free store ([Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/overview)) that accepts the same zip. Edge assigns its own ID, so publishing there needs one more allowed ID in the code. Edge also installs Chrome Web Store extensions directly.

## 4. Firefox Add-ons (AMO)

Firefox and Firefox Beta install only **Mozilla-signed** add-ons permanently. LibreWolf and Firefox Developer/Nightly can disable that requirement, but normal users cannot. You can get a signature in two ways:

| Channel | What users get | Review |
|---|---|---|
| **Unlisted** | A signed `.xpi` that you host yourself (GitHub release) | Automated review in minutes. No public page. |
| **Listed** | A public addons.mozilla.org page with automatic updates | Automated review, plus a possible human review later |

### One-time setup

1. Create a Mozilla account and sign in to the [Add-on Developer Hub](https://addons.mozilla.org/developers/). Accept the distribution agreement.
2. Generate API credentials at [Manage API Keys](https://addons.mozilla.org/developers/addon/api/key/): a *JWT issuer* (`user:12345:67`) and a *JWT secret*.
3. Put the issuer on line 2 and the secret on line 4 of the Git-ignored `compile-fg/Mozilla.txt`. To use encrypted storage outside the checkout, run this command and invoke the build with `-SignFirefox`:

   ```powershell
   powershell -ExecutionPolicy Bypass -File compile-fg\save-secret.ps1 -Amo
   ```

### Unlisted signing (simplest)

```powershell
compile-fg\compile.bat
```

With `Mozilla.txt` present, the build signs the production (`focusguardmain@focusguard.local`) and test (`focusguard-test@focusguard.local`) companions for unlisted distribution. It checks that each signed package matches its build before generating release notes and checksums. Existing AMO submissions for the same version are reusable when their package contents match. See the [Firefox signing workflow](Firefox-signing.md#optional-local-signing).

### Listed on addons.mozilla.org

1. Developer Hub > **Submit a New Add-on** > *On this site*.
2. Upload the unsigned production XPI from `compile-fg\<version>\`. The code is not minified, so no separate source upload is needed.
3. Fill in the listing:
   - name, summary, a description that says the add-on requires the FocusGuard Windows app, category *Privacy & Security* or *Productivity*, screenshots and a support link (GitHub issues);
   - a license: FocusGuard is not open source, so choose AMO's **All Rights Reserved** or custom-license option and link to the PolyForm Strict terms in `LICENSE.md`;
   - a **privacy policy**, because the manifest declares `browsingActivity` in `data_collection_permissions`; state that browsing data goes only to the local FocusGuard program;
   - reviewer notes explaining `nativeMessaging`, so reviewers know why the add-on cannot work alone.
4. Submit. After approval, the listing shows your developer name, and Firefox keeps the add-on updated.

## Release checklist

1. Commit your changes, then run `compile-fg\compile.bat`. It raises the version, builds, tests and packages everything into `compile-fg\<version>\`.
2. Check that the release folder contains the signed production and test XPIs. Verify the checksums and use `RELEASE-NOTES.md` for the release description.
3. Commit the version change in `CMakeLists.txt`, then tag and push it (`git tag v<version>`, `git push origin main v<version>`).
4. Create the GitHub release and attach the MSIs, CRXs, signed XPIs, and `SHA256SUMS.txt` from `compile-fg\<version>\`. Use the verified release notes for the release description. See [checksums and GitHub releases](#2-checksums-and-github-releases).
5. For a listed Firefox add-on, submit the XPI to AMO.
