# compile-fg

Double-click **`compile.bat`** to build, test and package FocusGuard. The results go to `compile-fg\<version>\`:

| File | What it is |
|---|---|
| `FocusGuard-<v>-Setup.msi` | Production installer |
| `FocusGuard-Test-<v>-Setup.msi` | Test installer (separate service, data and an amber TEST badge) |
| `FocusGuard-Chrome-<v>.crx`, `FocusGuard-Chrome-Test-<v>.crx` | Chromium companions signed with your keys (CRX3, verified after packing) |
| `FocusGuard-Chrome-<v>-WebStore.zip` | Upload package for the Chrome Web Store (no `"key"` field) |
| `FocusGuard-Firefox-<v>-unsigned.xpi`, `FocusGuard-Firefox-Test-<v>-unsigned.xpi` | Firefox / LibreWolf companions, checked with `web-ext lint` |
| `FocusGuard-Firefox-<v>.xpi` | Mozilla-signed companion (only with `-SignFirefox`) |
| `SHA256SUMS.txt`, `README.txt` | Checksums and notes for the release |

## Versioning

Versions are `1.1.x`. Each run hashes every tracked source file (`git ls-files`). If anything changed since the last successful compile, `x` in `CMakeLists.txt` goes up by one before building. If nothing changed, the version stays and that folder is rebuilt. If a build fails, `CMakeLists.txt` goes back to its previous version.

## Options

```text
compile.bat               bump if the source changed, build and test both variants and all companions
compile.bat -NoBump       keep the current version
compile.bat -Bump         force a new version
compile.bat -SkipTests    skip CTest (not for releases)
compile.bat -ProdOnly     production only      (-TestOnly: test only)
compile.bat -NoExtensions installers only
compile.bat -SignFirefox  also get a Mozilla-signed XPI (unlisted channel; needs save-secret.ps1 -Amo)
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

Everything secret stays in `%USERPROFILE%\.focusguard-signing`, outside the repository:

- `chrome-prod.pem` and `chrome-test.pem`: the Chromium companion keys. The companion IDs come from them, so **back them up**.
- `amo-credentials.dpapi`: Mozilla API credentials, stored with `save-secret.ps1 -Amo`.
- `codesign-password.dpapi`: the password of a PFX certificate, stored with `save-secret.ps1 -CodeSignPassword`.

`.dpapi` files can be decrypted only by your Windows account on this PC.

To sign the programs and MSIs, set `SignCertThumbprint=` or `SignPfx=` in `paths.ini`. `new-test-certificate.ps1` creates a self-signed certificate for trying the signing steps. Never use it for public releases.

See [docs/wiki/Publishing.md](../docs/wiki/Publishing.md) for certificates, the Chrome Web Store and Firefox Add-ons.

## Files

- `compile.bat`: double-click entry point; passes its options on and waits for a key press at the end.
- `compile.ps1`: the build pipeline.
- `pack-extension.mjs`: CRX3 packer and verifier, Web Store zip and key/ID helper (`node pack-extension.mjs id <key.pem>`).
- `save-secret.ps1`, `new-test-certificate.ps1`: signing helpers.
