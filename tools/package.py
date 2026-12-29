"""Create a reproducible KernelSU ZIP from reviewed sources and Android executables."""

from pathlib import Path
from hashlib import sha256
import subprocess
import sys
import re
import tarfile
import zipfile
import json
from cargo_inputs import appendix
import release_guard
from source import NAME, VERSION, digest as file_digest

if not __debug__:
    raise RuntimeError("Packaging requires enabled assertions")

release_guard.inputs()
release_guard.binaries()
ROOT = Path(__file__).resolve().parents[1]
work = ROOT / "work"
dist = ROOT / "dist"
dist.mkdir(exist_ok=True)
module = ROOT / "module"
files = {}
lock = json.loads((ROOT / "sources.lock.json").read_bytes())
assert file_digest(work / "core.inputs") == lock["concord"]["prepared_sha256"]
assert (
    file_digest(ROOT / "controller/Cargo.lock") == lock["controller_cargo_lock_sha256"]
)
assert file_digest(ROOT / "tools/prepare_core.py") == lock["preparation_sha256"]
assert file_digest(work / "boringssl.inputs") == lock["boringssl"]["prepared_sha256"]
assert (
    file_digest(ROOT / "tools/prepare_native.py")
    == lock["boringssl"]["preparation_sha256"]
)


def inspect(path):
    report = subprocess.check_output(["readelf", "-Whld", path], text=True)
    assert "AArch64" in report and "/system/bin/linker64" in report
    loads = [
        int(line.split()[-1], 16)
        for line in report.splitlines()
        if line.strip().startswith("LOAD ")
    ]
    assert loads and min(loads) >= 16384
    for line in report.splitlines():
        if line.strip().startswith("LOAD "):
            fields = line.split()
            alignment = int(fields[-1], 16)
            assert alignment & (alignment - 1) == 0
            assert (int(fields[2], 16) - int(fields[1], 16)) % alignment == 0
    binary = path.read_bytes()
    for marker in (
        b"\xff Go buildinf:",
        b"Go build ID:",
        b".go.buildinfo",
        b".gopclntab",
        b"runtime.goexit",
        b"_cgo_init",
        b"libconcord_tsnet.so",
        b"CONCORD_TSNET_LIB",
    ):
        assert marker not in binary, (path.name, marker)
    libs = re.findall(r"Shared library: \[(.*?)\]", report)
    assert libs and set(libs) <= {"libc.so", "libdl.so", "libm.so", "liblog.so"}, libs
    return {
        "arch": "arm64-v8a",
        "min_alignment": min(loads),
        "needed": libs,
        "sha256": sha256(path.read_bytes()).hexdigest(),
    }


evidence = {}
for name in ("concord", "ctl"):
    path = work / (name + "-android")
    evidence[name] = inspect(path)
    files["bin/" + name] = path.read_bytes()
for name in (
    "module.prop",
    "action.sh",
    "service.sh",
    "customize.sh",
    "uninstall.sh",
    "bridge.sh",
    "webroot/index.html",
    "webroot/ui.css",
    "webroot/app.js",
    "webroot/manager.js",
):
    data = (module / name).read_bytes()
    assert b"\r" not in data, name
    if name.endswith(".sh"):
        subprocess.run(["sh", "-n", module / name], check=True)
    files[name] = data
for name, entry in lock["geodata"].items():
    data = (work / name).read_bytes()
    assert sha256(data).hexdigest() == entry["sha256"], name
    files[name] = data
files["licenses/meta-rules-dat/LICENSE"] = (ROOT / "LICENSE").read_bytes()
assert file_digest(work / "src.tgz") == lock["concord"]["archive_sha256"]
with tarfile.open(work / "src.tgz") as src:
    for n in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        files["licenses/concord/" + n] = src.extractfile(
            lock["concord"]["prefix"] + n
        ).read()
assert files["licenses/concord/LICENSE"] == (ROOT / "LICENSE").read_bytes()
notices = appendix()
assert sha256(notices).hexdigest() == lock["cargo_notices_sha256"]
files["licenses/concord/THIRD_PARTY_NOTICES.md"] += notices
assert f"version={VERSION}\n".encode() in files["module.prop"]
assert VERSION.encode() in files["webroot/index.html"]
out = dist / f"{NAME}-arm64.zip"
with zipfile.ZipFile(out, "w") as z:
    for name, data in sorted(files.items()):
        info = zipfile.ZipInfo(name, (2026, 12, 28, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (
            0o100755 if name.startswith("bin/") or name.endswith(".sh") else 0o100644
        ) << 16
        z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
with zipfile.ZipFile(out) as z:
    assert z.namelist() == sorted(files)
    assert z.testzip() is None
    assert all(z.read(n) == data for n, data in files.items())
    assert z.read("module.prop").startswith(b"id=concord_root\n")
digest = sha256(out.read_bytes()).hexdigest()
(dist / "build.json").write_text(
    json.dumps(
        {
            "files": evidence,
            "package": out.name,
            "sha256": digest,
            "toolchain": lock["toolchain"],
            "inputs": {
                "concord": lock["concord"],
                "geodata": lock["geodata"],
                "boringssl": lock["boringssl"],
                "controller_lock": lock["controller_cargo_lock_sha256"],
                "preparation": lock["preparation_sha256"],
                "cargo_notices": lock["cargo_notices_sha256"],
            },
        },
        indent=2,
    )
    + "\n"
)
print(out.name, out.stat().st_size, digest)
subprocess.run([sys.executable, "-B", ROOT / "tools/preview.py"], check=True)
subprocess.run([sys.executable, "-B", ROOT / "tools/source.py"], check=True)
release_guard.delivery()
