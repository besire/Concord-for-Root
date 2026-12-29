"""Inventory the locked crates reachable on Android and retain their notices.

Cargo tree is evaluated in each package's own directory, including any upstream
workspace configuration. Test and unused platform dependencies stay out.
"""

from collections import defaultdict
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "work/core"
CTL = ROOT / "controller"
TARGET = "aarch64-linux-android"
REGISTRY = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
NOTICE = ("license", "licence", "copyright", "copying", "notice")


def resolve(directory, package, target):
    lock = tomllib.loads((directory / "Cargo.lock").read_text())
    locked = {(p["name"], p["version"]): p for p in lock["package"]}
    result = subprocess.check_output(
        [
            "cargo",
            "tree",
            "--frozen",
            "--target",
            target,
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}|{l}",
            "-p",
            package,
        ],
        cwd=directory,
        text=True,
        env={**os.environ, "CARGO_NET_OFFLINE": "true", "RUSTUP_TOOLCHAIN": "1.100.0"},
    )
    entries = {}
    for line in result.splitlines():
        label, license_id = line.removesuffix(" (*)").split("|")
        name, version, *location = label.replace(" (proc-macro)", "").split(" ", 2)
        key = (name, version.removeprefix("v"))
        record = locked[key]
        if location:
            path = Path(location[0].removeprefix("(").removesuffix(")")).resolve()
            if not (
                path == CTL
                or path.is_relative_to(CORE)
                or (name == "concord-share-links" and path == CTL / "share-links")
            ):
                raise ValueError("unexpected local crate " + name)
            if "source" in record:
                raise ValueError("crate source changed " + name)
        else:
            if (
                record["source"]
                != "registry+https://github.com/rust-lang/crates.io-index"
            ):
                raise ValueError("unexpected source " + name)
            path = next(
                (
                    f
                    for f in sorted(REGISTRY.glob(f"cache/*/{name}-{key[1]}.crate"))
                    if sha256(f.read_bytes()).hexdigest() == record["checksum"]
                ),
                None,
            )
            if not path:
                raise ValueError("missing or changed crate " + name)
        entries[key] = (license_id, path)
    if not any(name == package for name, _ in entries):
        raise ValueError("missing root package")
    return entries


def notice_path(name):
    parts = Path(name).parts
    return bool(parts) and (
        (len(parts) == 1 and parts[0].lower().startswith(NOTICE))
        or parts[0] in {".licenses", "licenses", "LICENSES"}
        or (
            len(parts) > 1
            and parts[-1].lower().startswith(("license", "copying", "notice"))
            and parts[-2].lower() in {"boringssl", "quickjs", "zlib", "zstd"}
        )
    )


def texts(path):
    if path.is_dir():
        if not path.is_relative_to(CORE / "vendor"):
            return
        for file in sorted(path.rglob("*")):
            name = file.relative_to(path).as_posix()
            if file.is_file() and notice_path(name):
                yield name, file.read_bytes()
        return
    # Read the exact verified archive, not an editable unpacked copy.
    with tarfile.open(path, "r:gz") as crate:
        for member in crate:
            name = member.name.split("/", 1)[-1]
            if member.isfile() and notice_path(name):
                yield name, crate.extractfile(member).read()


def appendix():
    ctl = resolve(CTL, "concord-control", TARGET)
    core = resolve(CORE, "concord-desktop", TARGET)
    for key in core.keys() & ctl.keys():
        if core[key] != ctl[key]:
            raise ValueError(f"conflicting inputs {key}")
    rows = []
    notices = defaultdict(list)
    for key, (lic, path) in sorted((core | ctl).items()):
        name, version = key
        if path.is_dir() and not path.is_relative_to(CORE / "vendor"):
            continue
        package = f"{name} {version}"
        roles = ", ".join(k for k, v in (("concord", core), ("ctl", ctl)) if key in v)
        supplied = list(texts(path))
        if key in ctl and not supplied:
            raise ValueError(f"missing controller license for {package}")
        for filename, data in supplied:
            notices[data.decode("utf-8")].append(f"{package} / {filename}")
        rows.append(
            f"| {package} | {roles} | {lic or 'See notice'} | {len(supplied)} |"
        )
    print(
        "Android Cargo packages including build dependencies",
        len(core),
        "core,",
        len(ctl),
        "controller,",
        len(notices),
        "unique notices",
    )
    intro = """
## Concord for Root build appendix

The preceding upstream notices are reproduced unchanged. This Android build
disables the optional Tailscale component. It does not distribute that shared
library. References to other implementations in the original text are retained.

The table lists third-party Cargo packages resolved for Android, including
build dependencies. The last column counts license and notice files supplied
in the package. Zero indicates that no separate notice file was found there.
Identical texts are grouped below. The two projects use their own Cargo locks.

| Package | Used by | License declared by the crate | Files |
|---|---|---|---|
"""
    sections = [intro.rstrip(), "\n".join(rows)]
    for body, names in sorted(notices.items(), key=lambda entry: entry[1]):
        sections.extend(["\n### " + ", ".join(sorted(names)) + "\n", body])
    return ("\n".join(sections) + "\n").encode()


if __name__ == "__main__":
    data = appendix()
    print("Cargo notices", len(data), sha256(data).hexdigest())
