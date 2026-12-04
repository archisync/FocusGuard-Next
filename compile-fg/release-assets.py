"""Sign and verify Firefox packages and write the FocusGuard release metadata."""

import argparse
import base64
from filecmp import cmp
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
from shutil import copy2
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen
from uuid import uuid4
from zipfile import BadZipFile, ZipFile


AMO_HOST = "addons.mozilla.org"
AMO_API = f"https://{AMO_HOST}/api/v5/"
JAR_SIGNATURE = {"META-INF/manifest.mf", "META-INF/mozilla.sf", "META-INF/mozilla.rsa"}


def require_version(path, manifest, version):
    actual = manifest.get("version")
    if actual != version:
        raise ValueError(f"{path.name} has version {actual!r}, expected {version}")


def firefox_payload(path, version, *, signed):
    with ZipFile(path) as archive:
        names = [entry.filename for entry in archive.infolist() if not entry.is_dir()]
        if len(names) != len(set(names)):
            raise ValueError(f"{path.name} contains duplicate ZIP entries")
        signature = {name for name in names if name.startswith("META-INF/")}
        if signed and not JAR_SIGNATURE <= signature:
            raise ValueError(f"{path.name} lacks Mozilla's signature files")
        if not signed and signature:
            raise ValueError(f"{path.name} is expected to be unsigned")
        payload = {name: archive.read(name) for name in names if name not in signature}
    # web-ext can strip the trailing newline when it repacks manifest.json.
    payload["manifest.json"] = payload["manifest.json"].rstrip(b"\r\n")
    manifest = json.loads(payload["manifest.json"])
    require_version(path, manifest, version)
    return manifest["browser_specific_settings"]["gecko"]["id"], payload


def verify_signed(unsigned, signed, version):
    if firefox_payload(unsigned, version, signed=False) != firefox_payload(signed, version, signed=True):
        raise ValueError(f"{signed.name} does not match the unsigned package for {version}")
    print(f"Verified {signed.name} matches the unsigned package for {version}.", flush=True)


def amo_request(url):
    target = urlparse(url)
    if target.scheme != "https" or target.netloc not in (AMO_HOST, "addons.cdn.mozilla.net"):
        raise ValueError("AMO returned an unexpected download host")

    request = Request(url)
    if target.netloc == AMO_HOST:
        def encode(data):
            return base64.urlsafe_b64encode(data).rstrip(b"=")

        now = int(time.time())
        claims = {"iss": os.environ["WEB_EXT_API_KEY"], "jti": uuid4().hex, "iat": now, "exp": now + 60}
        message = b".".join((encode(b'{"alg":"HS256","typ":"JWT"}'), encode(json.dumps(claims).encode())))
        mac = hmac.digest(os.environ["WEB_EXT_API_SECRET"].encode(), message, "sha256")
        # Do not forward the Authorization header through download redirects.
        request.add_unredirected_header("Authorization", "JWT " + (message + b"." + encode(mac)).decode())
    with urlopen(request, timeout=30) as response:
        return response.read()


def amo_version(url):
    try:
        return json.loads(amo_request(url))
    except HTTPError as error:
        if error.code == 404:
            return None
        raise RuntimeError(f"Mozilla version lookup failed (HTTP {error.code})") from error


def sign_firefox(version, unsigned, signed, source, node, web_ext):
    addon_id, _ = firefox_payload(unsigned, version, signed=False)
    url = AMO_API + f"addons/addon/{quote(addon_id, safe='')}/versions/{version}/"
    existing = amo_version(url)
    if existing is None:
        result = subprocess.run([
            node, web_ext, "sign", "--channel", "unlisted", "--amo-base-url", AMO_API,
            "--source-dir", str(source), "--artifacts-dir", str(source.parent / "signed"),
            "--timeout", "300000", "--approval-timeout", "0", "--no-config-discovery", "--no-input",
        ])
        existing = amo_version(url)
        if existing is None:
            raise RuntimeError(f"Mozilla did not register {addon_id} {version} (web-ext exit {result.returncode})")
    else:
        print(f"Found {addon_id} {version} on AMO. Checking that submission.", flush=True)

    deadline = time.monotonic() + 20 * 60
    while True:
        if existing.get("version") != version or existing.get("channel") != "unlisted":
            raise ValueError(f"Unexpected AMO version or channel for {addon_id}")
        file = existing.get("file") or {}
        status = file.get("status")
        if status == "public":
            break
        if status != "unreviewed":
            raise RuntimeError(f"Mozilla returned status {status!r} for {addon_id} {version}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{addon_id} {version} is still awaiting Mozilla approval. Retry the same build to resume.")
        time.sleep(5)
        existing = amo_version(url)
        if existing is None:
            raise RuntimeError(f"Mozilla could no longer find {addon_id} {version}")

    expected_hash = file.get("hash", "")
    data = amo_request(file["url"])
    if expected_hash.lower() != f"sha256:{sha256(data).hexdigest()}":
        raise ValueError(f"The signed download for {addon_id} did not match Mozilla's SHA-256")
    pending = signed.with_suffix(".xpi.tmp")
    try:
        pending.write_bytes(data)
        verify_signed(unsigned, pending, version)
        pending.replace(signed)
    finally:
        pending.unlink(missing_ok=True)


def describe_packages(version):
    descriptions = {
        f"FocusGuard-{version}-Setup.msi": "Production installer for Windows x64",
        f"FocusGuard-Chromium-{version}.crx": "Chromium companion for production",
        f"FocusGuard-Firefox-{version}.xpi": "Mozilla-signed Firefox / LibreWolf companion for production",
        f"FocusGuard-Firefox-{version}-unsigned.xpi": "Unsigned Firefox / LibreWolf companion for production development",
        f"FocusGuard-Test-{version}-Setup.msi": "Test installer for Windows x64",
        f"FocusGuard-Chromium-Test-{version}.crx": "Chromium companion for the test build",
        f"FocusGuard-Firefox-Test-{version}.xpi": "Mozilla-signed Firefox / LibreWolf companion for the test build",
        f"FocusGuard-Firefox-Test-{version}-unsigned.xpi": "Unsigned Firefox / LibreWolf companion for test development",
    }
    return descriptions


def legacy_packages(version):
    return {
        f"FocusGuard-Chrome-{version}.crx": f"FocusGuard-Chromium-{version}.crx",
        f"FocusGuard-Chrome-Test-{version}.crx": f"FocusGuard-Chromium-Test-{version}.crx",
        f"FocusGuard-Chrome-{version}-WebStore.zip": None,
    }


def write_release(version, release, build_info):
    # A same-version rebuild may have copied packages from an older build.
    for old_name, new_name in legacy_packages(version).items():
        old = release / old_name
        if old.is_file():
            if new_name and not (release / new_name).is_file():
                old.rename(release / new_name)
            else:
                old.unlink()

    descriptions = describe_packages(version)
    packages = [release / name for name in sorted(descriptions) if (release / name).is_file()]
    if not packages:
        raise ValueError(f"No FocusGuard {version} packages found")
    for package in packages:
        if package.suffix in (".xpi", ".crx"):
            # zipfile also supports the ZIP payload after a CRX3 header.
            with ZipFile(package) as archive:
                require_version(package, json.loads(archive.read("manifest.json")), version)
    checksums = [f"{sha256(package.read_bytes()).hexdigest()}  {package.name}" for package in packages]
    (release / "SHA256SUMS.txt").write_text("\n".join(checksums) + "\n", encoding="utf-8")

    rows = [f"| `{package.name}` | {descriptions[package.name]} |" for package in packages]
    instructions = [
        "Choose the production MSI and its browser companions for everyday use.",
        "The test build and its browser companions are for testing only.",
    ]
    if any(package.suffix == ".crx" for package in packages):
        instructions.append("For Chrome or Edge, load the `browser-extension` folder from the installed app and allow private-window access.")
    if any(package.suffix == ".xpi" and not package.name.endswith("-unsigned.xpi") for package in packages):
        instructions.append("In Firefox 140 or later, open **Add-ons and themes** and choose **Install Add-on From File** from the gear menu. Select the matching signed XPI and allow it to run in private windows.")
    if any(package.name.endswith("-unsigned.xpi") for package in packages):
        instructions.append("Unsigned Firefox packages are intended for development. Use the matching Mozilla-signed XPI for permanent installation in Firefox release or Beta.")

    readme = [f"FocusGuard {version}  ({build_info})", ""]
    readme.extend(f"{package.name}  {descriptions[package.name]}." for package in packages)
    readme.extend(["", "Verify a download in PowerShell with Get-FileHash <file> -Algorithm SHA256."])
    notes = [
        f"# FocusGuard {version}", "",
        "FocusGuard is a native Windows focus manager that blocks selected websites and apps on your schedule.", "",
        "## Downloads", "", "| File | Purpose |", "|---|---|", *rows, "",
        "## Installation", "", *(f"- {instruction}" for instruction in instructions), "",
        "## SHA-256 checksums", "", "```text", *checksums, "```", "",
        "Verify a download in PowerShell with `Get-FileHash <file> -Algorithm SHA256`.",
    ]
    (release / "README.txt").write_text("\n".join(readme) + "\n", encoding="utf-8")
    (release / "RELEASE-NOTES.md").write_text("\n".join(notes) + "\n", encoding="utf-8")
    print(f"Wrote release metadata for {len(packages)} verified {version} artifacts.")


def replace_file(source, destination):
    descriptor, filename = tempfile.mkstemp(dir=destination.parent, prefix=".focusguard-")
    os.close(descriptor)
    temporary = Path(filename)
    try:
        copy2(source, temporary)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


def publish_release(version, staged, release):
    if not release.exists():
        staged.rename(release)
        return

    # Updating individual files also works when the release folder is open.
    names = set(describe_packages(version)) | set(legacy_packages(version))
    names.update(("README.txt", "RELEASE-NOTES.md", "SHA256SUMS.txt"))
    changed = []
    for name in sorted(names):
        old, new = release / name, staged / name
        if old.is_file() != new.is_file() or (old.is_file() and not cmp(old, new, shallow=False)):
            changed.append(name)
    backup = staged.parent / "previous-release"
    backup.mkdir()
    for name in changed:
        if (release / name).is_file():
            copy2(release / name, backup / name)

    applied = []
    try:
        for name in changed:
            old, new = release / name, staged / name
            if new.is_file():
                replace_file(new, old)
            else:
                old.unlink()
            applied.append(name)
    except OSError:
        for name in reversed(applied):
            if (backup / name).is_file():
                replace_file(backup / name, release / name)
            else:
                (release / name).unlink()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    sign = modes.add_parser("sign-firefox")
    check = modes.add_parser("verify-firefox")
    for command in (sign, check):
        command.add_argument("version")
        command.add_argument("unsigned", type=Path)
        command.add_argument("signed", type=Path)
    sign.add_argument("source", type=Path)
    sign.add_argument("node")
    sign.add_argument("web_ext")
    write = modes.add_parser("write")
    write.add_argument("version")
    write.add_argument("release", type=Path)
    write.add_argument("build_info")
    publish = modes.add_parser("publish")
    publish.add_argument("version")
    publish.add_argument("staged", type=Path)
    publish.add_argument("release", type=Path)
    args = parser.parse_args()
    if args.mode == "sign-firefox":
        sign_firefox(args.version, args.unsigned, args.signed, args.source, args.node, args.web_ext)
    elif args.mode == "verify-firefox":
        verify_signed(args.unsigned, args.signed, args.version)
    elif args.mode == "write":
        write_release(args.version, args.release, args.build_info)
    else:
        publish_release(args.version, args.staged, args.release)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, BadZipFile) as error:
        raise SystemExit(f"Release packaging failed: {error}") from error
