"""Prepare the locked BoringSSL C/C++ sources without optional Go tooling.

Use the same, unmodified patch as boring-sys 5.4.0 with its default features.
Apply its native hunks in a disposable tree. Never extract the optional
toolchain sources or their test vectors. Do not
patch a shared Cargo cache or invoke a prebuilt library.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from cargo_inputs import REGISTRY
from prepare_core import ROOT, WORK, check, materialize

LOCK = json.loads((ROOT / "sources.lock.json").read_bytes())["boringssl"]
CRATE = LOCK["crate"]
PATCH = "patches/boring-pq.patch"
SOURCE = "deps/boringssl/"


def native_files(*, crate=None, verify=True, stats=None):
    packages = tomllib.loads((WORK / "core/Cargo.lock").read_text())["package"]
    (version,) = (p for p in packages if p["name"] == "boring-sys")
    target = f"boring-sys-{version['version']}"
    if verify:
        check(target == (CRATE if crate is None else crate), "unexpected native version")
    (archive,) = REGISTRY.glob(f"cache/*/{target}.crate")
    check(sha256(archive.read_bytes()).hexdigest() == version["checksum"], target)
    with TemporaryDirectory(dir=WORK) as tmp:
        folder = Path(tmp) / target
        count = 0
        with tarfile.open(archive, "r:gz") as src:
            for member in src:
                name = member.name.removeprefix(target + "/")
                if name == PATCH or name.startswith(SOURCE):
                    check(member.isfile(), "non-regular BoringSSL input")
                    base = Path(name).name
                    if name.endswith(".go") or base in ("go.mod", "go.sum", "go.work"):
                        count += 1
                        continue
                    src.extract(member, tmp, filter="data")
        if verify:
            check(count == LOCK["excluded_go"], "unexpected native tool inputs")
        patch = folder / PATCH
        patch_hash = sha256(patch.read_bytes()).hexdigest()
        if verify:
            check(patch_hash == LOCK["patch_sha256"], PATCH)
        if stats is not None:
            stats.update(crate=target, excluded_go=count, patch_sha256=patch_hash)
        cwd = folder / SOURCE
        # Match the default, non-Bazel build in boring-sys/build/main.rs.
        for args in (
            ["init", "-q"],
            ["apply", "--exclude=*.go", "--whitespace=fix", patch],
        ):
            subprocess.run(
                ["git", *args],
                cwd=cwd,
                env={
                    "PATH": os.environ["PATH"],
                    "HOME": tmp,
                    "GIT_CONFIG_NOSYSTEM": "1",
                },
                check=True,
            )
        for file in cwd.rglob("*"):
            name = file.relative_to(cwd).as_posix()
            if name.startswith(".git/") or file.is_dir():
                continue
            check(
                file.suffix != ".go"
                and file.name not in ("go.mod", "go.sum", "go.work"),
                name,
            )
            check(file.is_file() and not file.is_symlink(), name)
            yield (
                name,
                file.read_bytes(),
                (0o755 if file.stat().st_mode & 0o111 else 0o644),
            )


if __name__ == "__main__":
    materialize(WORK / "boringssl", native_files(), LOCK["prepared_sha256"])
