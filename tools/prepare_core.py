"""Prepare a checked, self-contained Rust build tree from the offline Concord tarball.

The release never builds in an upstream checkout or reuses a modified source tree.
Only the C ABI header is needed by the upstream Rust assertions. The build planner
is still referenced by upstream tests, but never registered as a Cargo build script.
"""

from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import tarfile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "work"
LOCK = json.loads((ROOT / "sources.lock.json").read_bytes())["concord"]
PREFIX = LOCK["prefix"]
TSNET = "crates/tsnet/"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def without_loader(data):
    text = data.decode()
    # Keep the upstream ABI and its test assertions. No production candidate
    # search, environment override, dynamic open, binding or staging remains.
    text = text.replace(
        "use std::path::PathBuf;", "#[cfg(test)]\nuse std::path::PathBuf;"
    )
    text = (
        text[: text.index("/// `CONCORD_TSNET_SHA256")]
        + "#[cfg(test)]\n"
        + text[text.index("fn candidates(") :]
    )
    text = (
        text[
            : text.index(
                '    if let Some(path) = std::env::var_os("CONCORD_TSNET_LIB")'
            )
        ]
        + text[text.index("    if let Some(dir) = std::env::current_exe()") :]
    )
    text = (
        text[: text.index("    /// Runs once; a library")]
        + """    fn load() -> Result<Library, LoadError> {
        Err(LoadError::NotFound {
            name: "tsnet".to_owned(),
            cause: "disabled at build time".to_owned(),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
"""
        + text[text.index("    /// Resolves and validates ABI version") :]
    )
    text = text.replace(
        "    fn into_library(self, lib: concord_dylib::Library) -> Library {\n"
        "        self.with_optional_lib(Some(lib))\n    }\n\n",
        "",
    )
    for declaration in ("struct Bound {", "impl Bound {", "fn kept_on_error<L, T>("):
        text = text.replace(
            declaration, '#[cfg(any(test, feature = "test-support"))]\n' + declaration
        )
    for marker in (
        "concord_dylib::open",
        "CONCORD_TSNET_",
        "fn bind(",
        "into_library(",
    ):
        check(marker not in text, "unexpected upstream loader")
    return text.encode()


def without_test_builder(data):
    # Even an accidental test-support feature cannot bring back a native
    # library builder. Keep the in-memory Rust stub and callers' signatures.
    text = data.decode().split("impl Library {", 1)[0]
    text = text.replace("use std::path::Path;\n", "").replace(
        "    kept_on_error,\n", ""
    )
    return (
        text
        + """impl Library {
    pub fn build_and_load_ctstest() -> Result<&'static Library, &'static LoadError> {
        Library::get()
    }
}
"""
    ).encode()


def without_tool(text):
    # Retain the upstream check for missing/ignored FFI test output. Drop
    # the xtask runners, including their independent toolchain discovery.
    return (
        text[text.index(b"const FFI_EXIT_NODE_TEST:") : text.index(b"pub fn check()")]
        + text[
            text.index(b"fn verify_ffi_test_output(") : text.index(b"/// `go` as found")
        ]
        + text[text.index(b"#[cfg(test)]") :]
    )


def files(archive, *, prefix=None, verify=True, stats=None):
    prefix = PREFIX if prefix is None else prefix
    if verify:
        check(
            sha256(archive.read_bytes()).hexdigest() == LOCK["archive_sha256"],
            "archive hash",
        )
    excluded = 0
    seen = set()
    with tarfile.open(archive, "r:gz") as src:
        for item in src:
            if item.isdir():
                continue
            check(item.isfile() and item.name.startswith(prefix), "non-regular input")
            name = item.name[len(prefix) :]
            parts = PurePosixPath(name).parts
            check(
                parts
                and not name.startswith("/")
                and ".." not in parts
                and name not in seen,
                "ambiguous input path",
            )
            seen.add(name)
            if name.startswith("vendor/tailscale/") or (
                name.startswith(TSNET + "go/") and name != TSNET + "go/cts.h"
            ):
                excluded += name.endswith(".go")
                continue
            if name == TSNET + "build.rs":
                continue
            check(not name.endswith((".go", "/go.mod", "/go.sum", "/go.work")), name)
            data = src.extractfile(item).read()
            if name == "Cargo.lock":
                lock_hash = sha256(data).hexdigest()
                if stats is not None:
                    stats["cargo_lock_sha256"] = lock_hash
                if verify:
                    check(lock_hash == LOCK["cargo_lock_sha256"], "Cargo.lock")
            if name == "xtask/src/main.rs":
                data = (
                    data.replace(b"mod go;", b"#[cfg(test)]\nmod go;")
                    .replace(b'        Some("check-go") => go::check(),\n', b"")
                    .replace(b" | check-go ", b" ")
                )
                check(b"check-go" not in data, "unexpected xtask command")
            if name == "xtask/src/go.rs":
                data = without_tool(data)
                check(b"Command" not in data, "unexpected xtask runner")
            if name == TSNET + "src/rx_ring.rs":
                for marker in (
                    b"pub(crate) type RxLayoutFn",
                    b"pub(crate) struct RawRxLayout",
                    b"impl RawRxLayout {",
                ):
                    data = data.replace(
                        marker,
                        b'#[cfg(any(test, feature = "test-support"))]\n' + marker,
                    )
            if name == TSNET + "src/lib.rs":
                data = without_loader(data)
            if name == TSNET + "src/test_support.rs":
                data = without_test_builder(data)
            yield name, data, 0o755 if item.mode & 0o111 else 0o644
    if stats is not None:
        stats["excluded_go"] = excluded
    check(
        (not verify or excluded == LOCK["excluded_go"]) and TSNET + "build.rs" in seen,
        "unexpected upstream inputs",
    )


def materialize(base, inputs, expected):
    check(not base.is_symlink(), "source tree is a link")
    base.mkdir(exist_ok=True)
    existing = set()
    for path in base.rglob("*"):
        check(not path.is_symlink(), "link in source tree")
        if not path.is_dir():
            existing.add(path.relative_to(base).as_posix())
    entries = []
    for name, data, mode in inputs:
        path = base / name
        if name in existing:
            check(
                path.is_file()
                and path.read_bytes() == data
                and (path.stat().st_mode & 0o777) == mode,
                "modified input " + name,
            )
            existing.remove(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(mode)
        entries.append(f"{mode:o} {sha256(data).hexdigest()}  {name}\n")
    check(not existing, "untracked files in prepared source")
    manifest = "".join(sorted(entries)).encode()
    digest = sha256(manifest).hexdigest()
    if expected is not None:
        check(digest == expected, f"prepared {base.name} tree hash {digest}")
    (WORK / (base.name + ".inputs")).write_bytes(manifest)
    print(base.name, "inputs", len(entries), digest)
    return len(entries), digest


def controller_tls(root, *, create):
    # An out-of-workspace path dependency gets a location-dependent Cargo
    # identity even with --remap-path-prefix. Use a fixed relative alias to
    # the verified tree. Never accept or replace an unrelated local entry.
    source = root / "work/core/vendor/rustls"
    alias = root / "controller/.rustls-source"
    relative = Path("../work/core/vendor/rustls")
    check(alias.parent.resolve() == alias.parent, "controller directory link")
    check(source.resolve() == source and source.is_dir(), "unexpected TLS source")
    if create and not alias.is_symlink() and not alias.exists():
        alias.symlink_to(relative, target_is_directory=True)
    check(
        alias.is_symlink()
        and alias.readlink() == relative
        and alias.resolve() == source,
        "unexpected controller TLS alias",
    )


def prepare():
    materialize(WORK / "core", files(WORK / "src.tgz"), LOCK["prepared_sha256"])
    controller_tls(ROOT, create=True)


if __name__ == "__main__":
    prepare()
