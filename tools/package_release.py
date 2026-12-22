"""Package a prepared release directory with a tested config and the log audit viewer."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Prepared release directory")
    parser.add_argument("config", type=Path, help="Tested config.json to include verbatim")
    parser.add_argument("archive", type=Path, help="Output ZIP outside the release directory")
    args = parser.parse_args()
    directory = args.directory.resolve()
    archive = args.archive.resolve()
    if not (directory / "investigator.exe").is_file():
        parser.error("release directory must contain investigator.exe")
    if archive.is_relative_to(directory):
        parser.error("output ZIP must be outside the release directory")

    root = Path(__file__).resolve().parents[1]
    template = root / "config.example.json"
    configs = {}
    for name, source in (("config.json", args.config), ("config.example.json", template)):
        try:
            data = source.read_bytes()
            json.loads(data)
        except (OSError, ValueError, UnicodeError):
            # JSON exceptions can contain configuration values, including credentials.
            parser.error(f"{name} is missing, unreadable or invalid JSON")
        configs[name] = data

    for name, data in configs.items():
        (directory / name).write_bytes(data)
    tools = directory / "tools"
    tools.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / "tools/log_audit.py", tools / "log_audit.py")
    shutil.copytree(root / "tools/log_audit", tools / "log_audit", dirs_exist_ok=True)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=archive.parent, suffix=".zip", delete=False) as file:
        temporary = Path(file.name)
    try:
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as package:
            for path in sorted(directory.rglob("*")):
                if path.is_file():
                    package.write(path, path.relative_to(directory).as_posix())
        temporary.replace(archive)
    finally:
        temporary.unlink(missing_ok=True)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    Path(str(archive) + ".sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"Packaged {archive} with config.json, config.example.json and the log audit viewer")


if __name__ == "__main__":
    main()
