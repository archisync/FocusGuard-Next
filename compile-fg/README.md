# compile-fg

Double-click **`compile.bat`** to build, test and package FocusGuard. The results go to `compile-fg\<version>\`:

| File | What it is |
|---|---|
| `FocusGuard-<v>-Setup.msi` | Production installer |
| `FocusGuard-Test-<v>-Setup.msi` | Test installer (separate service, data and an amber TEST badge) |
| `FocusGuard-Chromium-<v>.crx`, `FocusGuard-Chromium-Test-<v>.crx` | Chromium companions signed with your keys (CRX3, verified after packing) |
| `FocusGuard-Firefox-<v>-unsigned.xpi`, `FocusGuard-Firefox-Test-<v>-unsigned.xpi` | Firefox / LibreWolf companions, checked with `web-ext lint` |
| `FocusGuard-Firefox-<v>.xpi`, `FocusGuard-Firefox-Test-<v>.xpi` | Mozilla-signed companions. `Mozilla.txt` enables signing automatically. |
| `SHA256SUMS.txt`, `README.txt`, `RELEASE-NOTES.md` | Release notes and checksums for the final packages |

## Versioning

Versions are `1.1.x`. Each run hashes every tracked source file (`git ls-files`). If anything changed since the last successful compile, `x` in `CMakeLists.txt` goes up by one before building. If nothing changed, the version stays and that folder is rebuilt. Both MSIs, both Chromium CRXs, and both Firefox XPIs share one version. Signing keeps the Firefox manifest version. A build or signing failure leaves the previous release folder in place and restores the original version in `CMakeLists.txt`.

## Options

```text
compile.bat               bump if the source changed, build and test both variants and all companions
compile.bat -NoBump       keep the current version
compile.bat -Bump         force a new version
compile.bat -SkipTests    skip CTest (not for releases)
compile.bat -ProdOnly     production only      (-TestOnly: test only)
compile.bat -NoExtensions installers only
compile.bat -SignFirefox  require Mozilla signing (uses Mozilla.txt or the encrypted AMO credentials)
compile.bat -Redetect     search for the build tools again
```

## Tools

No Visual Studio is needed. On the first run the script looks for these tools in a shared `tools` folder two levels above the repository (`<projects root>\tools`), then on the Desktop, in `C:\tools` and in `D:\tools`:

- CMake and Ninja
- llvm-mingw (clang)
- WiX 4
- Node.js 24
- Python 3
- optionally web-ext and the Windows SDK `signtool`

The paths it finds go into `paths.ini`, which is machine-specific and never committed. Edit that file to point at other copies.

## Secrets

Store reusable signing credentials in `%USERPROFILE%\.focusguard-signing`, outside the repository:

- `chrome-prod.pem` and `chrome-test.pem`: the Chromium companion keys. The companion IDs come from them, so **back them up**.
- `amo-credentials.dpapi`: Mozilla API credentials, stored with `save-secret.ps1 -Amo`.
- `codesign-password.dpapi`: the password of a PFX certificate, stored with `save-secret.ps1 -CodeSignPassword`.

`.dpapi` files can be decrypted only by your Windows account on this PC. To sign automatically, put the JWT issuer on line 2 and JWT secret on line 4 of the Git-ignored `compile-fg/Mozilla.txt`. The build waits for both selected XPIs to be signed, checks that their contents match, and writes checksums for the signed files. Use `-SignFirefox` with the encrypted store when you prefer to keep credentials outside the checkout.

To sign the programs and MSIs, set `SignCertThumbprint=` or `SignPfx=` in `paths.ini`. `new-test-certificate.ps1` creates a self-signed certificate for trying the signing steps. Never use it for public releases.

See [docs/wiki/Publishing.md](../docs/wiki/Publishing.md) for certificates, the Chrome Web Store and Firefox Add-ons.

## Files

- `compile.bat`: double-click entry point; passes its options on and waits for a key press at the end.
- `compile.ps1`: the build pipeline.
- `release-assets.py`: Firefox signing and verification, release notes, and checksums.
- `pack-extension.mjs`: CRX3 packer, verifier, and key/ID helper (`node pack-extension.mjs id <key.pem>`).
- `save-secret.ps1`, `new-test-certificate.ps1`: signing helpers.
