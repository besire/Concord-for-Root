"""Fail closed on unexpected build inputs, extra payloads and mixed runtimes."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from zipfile import ZipFile

from source import DIST, NAME, ROOT, VERSION, digest, sources, check_locks

if not __debug__:
    raise RuntimeError("Release checks require enabled assertions")

WORK = ROOT / "work"
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", WORK / "target"))
ARM = "aarch64-linux-android"
MODULE = {
    "bin/ctl",
    "bin/concord",
    "geoip.metadb",
    "GeoSite.dat",
    "module.prop",
    "action.sh",
    "customize.sh",
    "bridge.sh",
    "uninstall.sh",
    "service.sh",
    "webroot/index.html",
    "webroot/manager.js",
    "webroot/app.js",
    "webroot/ui.css",
    "licenses/concord/LICENSE",
    "licenses/concord/THIRD_PARTY_NOTICES.md",
    "licenses/meta-rules-dat/LICENSE",
}
RUNTIME = (
    b"\xff Go buildinf:",
    b"Go build ID:",
    b".go.buildinfo",
    b".note.go.buildid",
    b".gopclntab",
    b"runtime.goexit",
    b"runtime.morestack",
    b"_cgo_init",
    b"crosscall2",
)
LOADER = (b"libconcord_tsnet.so", b"CONCORD_TSNET_LIB", b"CONCORD_TSNET_SHA256")
MANIFESTS = {"go.mod", "go.sum", "go.work", "go.work.sum"}


def verify_tree(name, expected):
    root = WORK / name
    index = WORK / (name + ".inputs")
    assert not root.is_symlink() and not index.is_symlink()
    assert digest(index) == expected, name
    entries = []
    for file in root.rglob("*"):
        assert not file.is_symlink()
        if file.is_dir():
            continue
        assert file.is_file()
        mode = file.stat().st_mode & 0o777
        path = file.relative_to(root).as_posix()
        assert not forbidden(file), path
        entries.append(f"{mode:o} {digest(file)}  {path}\n")
    assert "".join(sorted(entries)).encode() == index.read_bytes(), name
    return len(entries)


def forbidden(file):
    return file.suffix.lower() == ".go" or file.name.lower() in MANIFESTS


def check_directory():
    allowed = {
        f"{NAME}-arm64.zip",
        f"{NAME}-source.zip",
        "Concord-Preview.html",
        "build.json",
        "SHA256SUMS",
    }
    if DIST.resolve() != DIST:
        raise ValueError("linked release directory")
    if DIST.exists():
        for file in DIST.iterdir():
            if file.is_symlink() or not file.is_file() or file.name not in allowed:
                raise ValueError(
                    "unexpected file in dist, use a clean release directory: "
                    + file.name
                )
    return allowed


def preflight():
    lock = check_locks()
    assert lock["toolchain"]["target"] == ARM and lock["toolchain"]["api"] == 24
    assert digest(WORK / "src.tgz") == lock["concord"]["archive_sha256"]
    for name, entry in lock["geodata"].items():
        assert digest(WORK / name) == entry["sha256"], name
    return lock


def inputs():
    check_directory()
    lock = preflight()
    assert digest(WORK / "core/Cargo.lock") == lock["concord"]["cargo_lock_sha256"]
    assert (
        verify_tree("core", lock["concord"]["prepared_sha256"])
        == lock["concord"]["prepared_files"]
    )
    from prepare_core import controller_tls

    controller_tls(ROOT, create=False)
    assert (
        verify_tree("boringssl", lock["boringssl"]["prepared_sha256"])
        == lock["boringssl"]["prepared_files"]
    )
    tsnet = WORK / "core/crates/tsnet"
    assert not (tsnet / "build.rs").exists()
    assert not (WORK / "core/vendor/tailscale").exists()
    assert list((tsnet / "go").iterdir()) == [tsnet / "go/cts.h"]
    lib = (tsnet / "src/lib.rs").read_bytes()
    assert b"disabled at build time" in lib
    assert all(
        token not in lib for token in (b"concord_dylib::open", b"CONCORD_TSNET_")
    )
    assert b"check-go" not in (WORK / "core/xtask/src/main.rs").read_bytes()
    for target in (TARGET, TARGET / ARM):
        caches = list((target / "release/build").glob("boring-sys*/**/CMakeCache.txt"))
        assert caches, "missing native configuration"
        for file in caches:
            assert {
                f"CMAKE_HOME_DIRECTORY:INTERNAL={WORK}/boringssl",
                "GO_EXECUTABLE:FILEPATH=OFF",
                "BUILD_TESTING:BOOL=OFF",
            } <= set(file.read_text().splitlines())
    # Only project inputs and generated Cargo outputs. The immutable upstream
    # archives, reference binaries and private backups are outside these trees.
    for directory in (
        ROOT / "module",
        ROOT / "controller",
        ROOT / "tools",
        ROOT / "docs",
        TARGET,
    ):
        for path in directory.rglob("*"):
            assert not forbidden(path), path.name
    assert not any(forbidden(f) for f in ROOT.iterdir())
    manifest = tomllib.loads((ROOT / "controller/Cargo.toml").read_text())
    assert manifest["package"]["version"] == VERSION
    assert [p.name for p in (ROOT / "controller/src/bin").iterdir()] == ["ctl.rs"]
    assert not (ROOT / "controller/src/main.rs").exists()
    print(
        "PASS verified input trees, no Go inputs, disabled optional builder and loader"
    )


def check_executable(file, android):
    data = file.read_bytes()
    assert data.startswith(b"\x7fELF")
    for marker in (
        RUNTIME
        + LOADER
        + (
            b"/var/tmp/",
            b"/.cargo/registry/",
            str(ROOT).encode() + b"/",
            str(Path.home()).encode() + b"/",
        )
    ):
        assert marker not in data, (file.name, marker)
    report = subprocess.check_output(
        ["readelf", "-Whld", file], text=True, env={**os.environ, "LC_ALL": "C"}
    )
    shared = re.findall(r"Shared library: \[(.*?)\]", report)
    if android:
        assert "AArch64" in report and "/system/bin/linker64" in report
        assert shared and set(shared) <= {"libc.so", "libdl.so", "libm.so", "liblog.so"}
        loads = [
            line.split()
            for line in report.splitlines()
            if line.strip().startswith("LOAD ")
        ]
        assert loads
        for fields in loads:
            alignment = int(fields[-1], 16)
            assert alignment >= 16384 and alignment & (alignment - 1) == 0
            assert (int(fields[2], 16) - int(fields[1], 16)) % alignment == 0
    else:
        assert "X86-64" in report
        assert shared and set(shared) <= {
            "libc.so.6",
            "libm.so.6",
            "libstdc++.so.6",
            "libgcc_s.so.1",
        }
    print("PASS", file.name, len(data), sha256(data).hexdigest(), " ".join(shared))


def binaries():
    for name in ("ctl", "concord"):
        binary = WORK / (name + "-android")
        assert (
            not binary.is_symlink()
            and binary.read_bytes() == (TARGET / ARM / "release" / name).read_bytes()
        )
        check_executable(binary, True)
        host = WORK / ("ctl" if name == "ctl" else "concord-linux")
        assert (
            not host.is_symlink()
            and host.read_bytes() == (TARGET / "release" / name).read_bytes()
        )
        check_executable(host, False)


def archive(path, names):
    with ZipFile(path) as z:
        assert z.testzip() is None and z.namelist() == sorted(names)
        for item in z.infolist():
            file = Path(item.filename)
            assert not file.is_absolute() and ".." not in file.parts
            assert not forbidden(file)
            assert not item.is_dir() and item.file_size
            assert item.date_time == (2026, 12, 28, 0, 0, 0)
            mode = (
                0o100755
                if file.suffix == ".sh" or item.filename.startswith("bin/")
                else 0o100644
            )
            assert item.external_attr >> 16 == mode


def delivery():
    assert check_directory() == {f.name for f in DIST.iterdir()}
    package = DIST / f"{NAME}-arm64.zip"
    source = DIST / f"{NAME}-source.zip"
    preview = DIST / "Concord-Preview.html"
    build = DIST / "build.json"
    files = sorted((package, source, preview, build))
    assert (DIST / "SHA256SUMS").read_bytes() == "".join(
        f"{digest(f)}  {f.name}\n" for f in files
    ).encode()
    info = json.loads(build.read_bytes())
    assert info["package"] == package.name and info["sha256"] == digest(package)
    assert set(info["files"]) == {"concord", "ctl"}
    geodata = check_locks()["geodata"]
    assert info["inputs"]["geodata"] == geodata
    archive(package, MODULE)
    with ZipFile(package) as z:
        for name in info["files"]:
            data = z.read("bin/" + name)
            assert data == (WORK / (name + "-android")).read_bytes()
            assert sha256(data).hexdigest() == info["files"][name]["sha256"]
        for name, entry in geodata.items():
            assert sha256(z.read(name)).hexdigest() == entry["sha256"], name
        for key in MODULE:
            if key.startswith(("bin/", "licenses/")) or key in geodata:
                continue
            data = z.read(key)
            assert data == (ROOT / "module" / key).read_bytes()
            assert b"mockKSU" not in data and b"\r" not in data
        for project in ("concord", "meta-rules-dat"):
            assert z.read(f"licenses/{project}/LICENSE") == (ROOT / "LICENSE").read_bytes()
        assert b"## Concord for Root build appendix" in z.read(
            "licenses/concord/THIRD_PARTY_NOTICES.md"
        )
    listing = {p.relative_to(ROOT).as_posix(): p for p in sources()}
    assert all(
        not f.is_symlink() and f.resolve().is_relative_to(ROOT)
        for f in listing.values()
    )
    assert all(
        not key.startswith(("work/", "dist/"))
        or key in {
            "dist/build.json",
            "work/src.tgz",
            "work/geoip.metadb",
            "work/GeoSite.dat",
        }
        for key in listing
    )
    archive(source, listing)
    with ZipFile(source) as z:
        for key, f in listing.items():
            assert z.read(key) == f.read_bytes(), key
    html = preview.read_bytes()
    assert (ROOT / "tools/demo.js").read_bytes() in html
    assert (ROOT / "module/webroot/ui.css").read_bytes() in html
    assert b"mockKSU" in html and b"window.ksu" not in html and b"ksu://" not in html
    print(
        "PASS exact module",
        len(MODULE),
        "members, source",
        len(listing),
        "members, independent preview, SHA256SUMS",
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["preflight"]:
        preflight()
    elif len(sys.argv) == 1:
        inputs()
        binaries()
        delivery()
    else:
        raise ValueError("expected preflight or no arguments")
