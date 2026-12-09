"""Build an allowlisted, reproducible unpacked-extension ZIP and checksum."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

RUNTIME_FILES = (
    "github.mjs", "manifest.json", "popup.css", "popup.html", "popup.mjs",
    "icons/16.png", "icons/32.png", "icons/48.png", "icons/128.png",
)


def build(destination: Path) -> Path:
    source = Path(__file__).resolve().parent
    version = json.loads((source / "manifest.json").read_text(encoding="utf-8"))["version"]
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / f"zerovant-extension-{version}.zip"
    contents = {name: source / name for name in RUNTIME_FILES}
    contents["LICENSE"] = source.parent / "LICENSE"
    with ZipFile(archive, "w") as output:
        for name, path in sorted(contents.items()):
            info = ZipInfo(name)
            info.external_attr = 0o100644 << 16
            output.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    print(f"{digest}  {archive.name}")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    build(parser.parse_args().output)
