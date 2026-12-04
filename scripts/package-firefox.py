"""Build a reproducible unsigned Firefox XPI without changing browser settings."""
import argparse
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parent.parent
FILES = (
    "background.html", "background.js", "policy.js", "blocked.html", "blocked.js",
    "popup.html", "popup.js", "manage.html", "manage.js", "style.css", "icon16.png", "icon48.png", "icon128.png",
)

def package(variant: str, output: Path, version: str | None = None) -> Path:
    source = ROOT / "browser-extension-firefox"
    selected = "manifest.test.json" if variant == "test" else "manifest.json"
    manifest = json.loads((source / selected).read_text(encoding="utf-8"))
    if version is not None:
        if not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){1,3}", version):
            raise ValueError("Version must contain two to four numeric components.")
        if any(int(part) > 65535 for part in version.split(".")):
            raise ValueError("Version components must be at most 65535.")
        manifest["version"] = version
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    staging = output / f"firefox-{variant}-source"
    staging.mkdir(exist_ok=True)
    payloads = {name: (source / name).read_bytes() for name in FILES}
    # One policy implementation is canonical. Source tests also reject drift.
    payloads["policy.js"] = (ROOT / "browser-extension" / "policy.js").read_bytes()
    payloads["manifest.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    for name, data in payloads.items():
        target = staging / name
        if target.is_symlink():
            raise ValueError("Package output must not contain symbolic links.")
        target.write_bytes(data)
    target = output / f"FocusGuard-Firefox-{variant}-{manifest['version']}-unsigned.xpi"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return target

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("prod", "test"), default="prod")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version")
    arguments = parser.parse_args()
    print(package(arguments.variant, arguments.output, arguments.version))
