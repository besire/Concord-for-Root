"""Package only reviewable project sources and verify delivery against the working tree."""

import json
import zipfile
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
VERSION = next(
    line.split("=", 1)[1]
    for line in (ROOT / "module/module.prop").read_text(encoding="utf-8").splitlines()
    if line.startswith("version=")
)
assert VERSION and set(VERSION) <= set("0123456789abcdefghijklmnopqrstuvwxyz.-")
NAME = f"Concord-for-Root-{VERSION}"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def candidates():
    for name in [
        ".gitattributes",
        ".gitignore",
        "CHANGELOG.md",
        "LICENSE",
        "PLAN.md",
        "README.md",
        "TESTING.md",
        "companion/AndroidManifest.xml",
        "docs/ARCHITECTURE.md",
        "docs/COMPATIBILITY.md",
        "tools/loader_fixture.rs",
        "tools/source.list",
        "controller/Cargo.toml",
        "controller/Cargo.lock",
        "controller/share-links/Cargo.toml",
        "controller/share-links/lib.rs",
        "sources.lock.json",
        "update.json",
        "dist/build.json",
        "work/GeoSite.dat",
        "work/geoip.metadb",
        "work/src.tgz",
    ]:
        yield ROOT / name
    yield from (ROOT / ".github").rglob("*.yml")
    yield from (ROOT / "controller/src/config/fixtures").glob("*.yaml")
    for f in (ROOT / "controller/src").rglob("*.rs"):
        assert not f.is_symlink() and f.resolve().is_relative_to(
            ROOT / "controller/src"
        )
        assert all(not piece.startswith(".") for piece in f.relative_to(ROOT).parts)
        yield f
    # Never walk work/, device data, editor settings, caches or untracked downloads.
    for base, extensions in [
        ("companion/res/drawable", {".xml"}),
        ("companion/src", {".java"}),
        ("companion/test", {".java"}),
        ("docs/images", {".png", ".svg"}),
        ("module", {".sh", ".prop"}),
        ("module/webroot", {".js", ".html", ".css"}),
        ("tools", {".py", ".js", ".sh"}),
    ]:
        for f in (ROOT / base).iterdir():
            if f.is_file() and f.suffix in extensions and not f.name.startswith("."):
                assert not f.is_symlink() and f.resolve().is_relative_to(ROOT)
                yield f


def sources():
    # Never ship a locally-added source or helper just because its suffix
    # matches. The reviewed list works unchanged in an unpacked source ZIP.
    expected = (ROOT / "tools/source.list").read_text().splitlines()
    paths = sorted(candidates())
    actual = sorted(p.relative_to(ROOT).as_posix() for p in paths)
    if actual != expected:
        raise ValueError(
            "source.list differs from package inputs: "
            + repr(sorted(set(actual) ^ set(expected)))
        )
    for file in paths:
        if not file.is_file() or file.resolve() != file:
            raise ValueError("irregular source file: " + file.name)
        yield file


def check_locks():
    if not __debug__:
        raise RuntimeError("Packaging requires enabled assertions")
    lock = json.loads((ROOT / "sources.lock.json").read_text(encoding="utf-8"))
    for file, expected in (
        ("controller/Cargo.lock", lock["controller_cargo_lock_sha256"]),
        ("tools/prepare_core.py", lock["preparation_sha256"]),
        ("tools/prepare_native.py", lock["boringssl"]["preparation_sha256"]),
    ):
        path = ROOT / file
        if path.resolve() != path or digest(path) != expected:
            raise ValueError("changed locked input: " + file)
    return lock


def main():
    lock = check_locks()
    build = json.loads((DIST / "build.json").read_text(encoding="utf-8"))
    phone = DIST / f"{NAME}-arm64.zip"
    assert build["package"] == phone.name and digest(phone) == build["sha256"]
    files = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in sources()}
    assert sha256(files["work/src.tgz"]).hexdigest() == lock["concord"]["archive_sha256"]
    with zipfile.ZipFile(phone) as z:
        assert z.testzip() is None
        for key, data in files.items():
            if key.startswith("module/"):
                assert z.read(key.removeprefix("module/")) == data, key
        for name, row in build["files"].items():
            assert sha256(z.read("bin/" + name)).hexdigest() == row["sha256"]
        assert ("version=" + VERSION + "\n").encode() in z.read("module.prop")
        assert b"mockKSU" not in z.read("webroot/app.js")
    target = DIST / f"{NAME}-source.zip"
    with zipfile.ZipFile(target, "w") as z:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 28, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        assert z.namelist() == sorted(files)
        assert all(z.read(key) == data for key, data in files.items())
    outputs = [phone, target, DIST / "build.json", DIST / "Concord-Preview.html"]
    manifest = "".join(f"{digest(path)}  {path.name}\n" for path in sorted(outputs))
    (DIST / "SHA256SUMS").write_text(manifest, encoding="utf-8", newline="\n")
    print(target.name, len(files), "files", digest(target))


if __name__ == "__main__":
    main()
