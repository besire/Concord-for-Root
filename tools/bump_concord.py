"""Refresh sources.lock.json (and optionally bump module alpha version) for a new upstream Concord release.

Keeps every security boundary intact:
- Upstream LICENSE must remain byte-identical to root LICENSE (GPL-3.0-or-later).
- Zero Go files / Go manifests survive in work/core or work/boringssl.
- Optional tsnet builder/loader stripping must match cleanly.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "work"
LOCK_FILE = ROOT / "sources.lock.json"


def file_digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def load_lock() -> dict:
    return json.loads(LOCK_FILE.read_text(encoding="utf-8"))


def save_lock(lock: dict) -> None:
    LOCK_FILE.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def detect_prefix(archive: Path) -> str:
    roots = set()
    with tarfile.open(archive, "r:gz") as src:
        for item in src:
            top = item.name.split("/", 1)[0]
            if top:
                roots.add(top)
    if len(roots) != 1:
        raise ValueError(f"expected single archive root directory, got {sorted(roots)}")
    return next(iter(roots)) + "/"


def bump_prerelease_version(current: str) -> str:
    m = re.fullmatch(r"(\d+\.\d+\.\d+)-(alpha|beta|rc)\.(\d+)", current)
    if m:
        base, channel, num = m.groups()
        return f"{base}-{channel}.{int(num) + 1}"
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", current)
    if m:
        major, minor, patch = (int(x) for x in m.groups())
        return f"{major}.{minor}.{patch + 1}-alpha.1"
    raise ValueError(f"unsupported version format: {current}")


def apply_version_bump() -> tuple[str, int]:
    prop_path = ROOT / "module/module.prop"
    prop = prop_path.read_text(encoding="utf-8")
    ver_m = re.search(r"^version=(.+)$", prop, re.M)
    code_m = re.search(r"^versionCode=(\d+)$", prop, re.M)
    if not ver_m or not code_m:
        raise ValueError("module.prop missing version or versionCode")
    old_ver = ver_m.group(1).strip()
    new_ver = bump_prerelease_version(old_ver)
    new_code = int(code_m.group(1)) + 1

    prop_next = re.sub(r"^version=.+$", f"version={new_ver}", prop, count=1, flags=re.M)
    prop_next = re.sub(
        r"^versionCode=\d+$", f"versionCode={new_code}", prop_next, count=1, flags=re.M
    )
    prop_path.write_text(prop_next, encoding="utf-8", newline="\n")

    cargo_toml = ROOT / "controller/Cargo.toml"
    toml_text = cargo_toml.read_text(encoding="utf-8")
    toml_next, n = re.subn(
        r'(?m)^(version\s*=\s*")' + re.escape(old_ver) + r'(")$',
        rf"\g<1>{new_ver}\g<2>",
        toml_text,
        count=1,
    )
    if n != 1:
        raise ValueError("failed to update version in controller/Cargo.toml")
    cargo_toml.write_text(toml_next, encoding="utf-8", newline="\n")

    cargo_lock = ROOT / "controller/Cargo.lock"
    lock_text = cargo_lock.read_text(encoding="utf-8")
    lock_next, n = re.subn(
        r'(\[\[package\]\]\r?\nname = "concord-control"\r?\nversion = ")'
        + re.escape(old_ver)
        + r'(")',
        rf"\g<1>{new_ver}\g<2>",
        lock_text,
        count=1,
    )
    if n != 1:
        raise ValueError("failed to update concord-control version in controller/Cargo.lock")
    cargo_lock.write_text(lock_next, encoding="utf-8", newline="\n")

    index_html = ROOT / "module/webroot/index.html"
    html_text = index_html.read_text(encoding="utf-8")
    html_next, n = re.subn(
        r"(<p class=\"aboutLine\">Concord for Root · )" + re.escape(old_ver) + r"(</p>)",
        rf"\g<1>{new_ver}\g<2>",
        html_text,
        count=1,
    )
    if n != 1:
        raise ValueError("failed to update version in module/webroot/index.html")
    index_html.write_text(html_next, encoding="utf-8", newline="\n")

    readme = ROOT / "README.md"
    readme_text = readme.read_text(encoding="utf-8")
    old_badge = old_ver.replace("-", "--")
    new_badge = new_ver.replace("-", "--")
    readme_next, n = re.subn(
        r"(badge/Release-)" + re.escape(old_badge) + r"(-orange)",
        rf"\g<1>{new_badge}\g<2>",
        readme_text,
        count=1,
    )
    if n != 1:
        raise ValueError("failed to update release badge in README.md")
    readme.write_text(readme_next, encoding="utf-8", newline="\n")

    arch = ROOT / "docs/ARCHITECTURE.md"
    if arch.exists():
        arch_text = arch.read_text(encoding="utf-8")
        arch_next = arch_text.replace(f"**{old_ver} · ", f"**{new_ver} · ", 1)
        arch.write_text(arch_next, encoding="utf-8", newline="\n")

    return new_ver, new_code


def stage_core(tag: str, commit: str, archive_url: str, archive_file: str | None) -> None:
    import prepare_core

    WORK.mkdir(exist_ok=True)
    archive = WORK / "src.tgz"
    if archive_file:
        src_path = Path(archive_file).resolve()
        if src_path != archive.resolve():
            shutil.copyfile(src_path, archive)
    else:
        req = urllib.request.Request(
            archive_url, headers={"User-Agent": "concord-for-root-sync"}
        )
        with urllib.request.urlopen(req, timeout=120) as resp, archive.open("wb") as out:
            shutil.copyfileobj(resp, out)

    prefix = detect_prefix(archive)
    with tarfile.open(archive, "r:gz") as tar:
        upstream_license = tar.extractfile(prefix + "LICENSE").read()
    if upstream_license != (ROOT / "LICENSE").read_bytes():
        raise ValueError(
            "upstream Concord LICENSE changed; manual legal review required before syncing"
        )

    core_dir = WORK / "core"
    if core_dir.exists():
        shutil.rmtree(core_dir)

    stats: dict = {}
    count, prepared_hash = prepare_core.materialize(
        core_dir,
        prepare_core.files(archive, prefix=prefix, verify=False, stats=stats),
        None,
    )
    prepare_core.controller_tls(ROOT, create=True)

    packages = tomllib.loads((core_dir / "Cargo.lock").read_text(encoding="utf-8"))[
        "package"
    ]
    (boring,) = (p for p in packages if p["name"] == "boring-sys")

    lock = load_lock()
    lock["concord"].update(
        {
            "tag": tag,
            "commit": commit,
            "archive": archive_url,
            "prefix": prefix,
            "archive_sha256": file_digest(archive),
            "prepared_sha256": prepared_hash,
            "prepared_files": count,
            "excluded_go": stats["excluded_go"],
            "cargo_lock_sha256": stats["cargo_lock_sha256"],
        }
    )
    lock["boringssl"]["crate"] = f"boring-sys-{boring['version']}"
    save_lock(lock)
    print(f"CORE_STAGE_OK tag={tag} files={count} boring={lock['boringssl']['crate']}")


def stage_finalize(bump_version: bool) -> None:
    import cargo_inputs
    import prepare_core
    import prepare_native

    bssl_dir = WORK / "boringssl"
    if bssl_dir.exists():
        shutil.rmtree(bssl_dir)

    stats: dict = {}
    bssl_count, bssl_hash = prepare_core.materialize(
        bssl_dir,
        prepare_native.native_files(verify=False, stats=stats),
        None,
    )

    next_version = None
    if bump_version:
        next_version, next_code = apply_version_bump()
        print(f"BUMPED_VERSION={next_version} versionCode={next_code}")

    # Refresh controller Cargo.lock cleanly offline in case vendor/rustls bumped version.
    subprocess.run(
        ["cargo", "metadata", "--offline", "--format-version", "1", "--no-deps"],
        cwd=ROOT / "controller",
        stdout=subprocess.DEVNULL,
        check=True,
    )

    notices_hash = sha256(cargo_inputs.appendix()).hexdigest()
    lock = load_lock()
    lock["boringssl"].update(
        {
            "crate": stats["crate"],
            "excluded_go": stats["excluded_go"],
            "patch_sha256": stats["patch_sha256"],
            "prepared_sha256": bssl_hash,
            "prepared_files": bssl_count,
            "preparation_sha256": file_digest(ROOT / "tools/prepare_native.py"),
        }
    )
    lock["controller_cargo_lock_sha256"] = file_digest(ROOT / "controller/Cargo.lock")
    lock["preparation_sha256"] = file_digest(ROOT / "tools/prepare_core.py")
    lock["cargo_notices_sha256"] = notices_hash
    save_lock(lock)
    if next_version:
        print(f"NEXT_VERSION={next_version}")
    print(f"FINALIZE_OK boringssl_files={bssl_count} notices={notices_hash}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=("core", "finalize"), required=True)
    parser.add_argument("--tag")
    parser.add_argument("--commit")
    parser.add_argument("--archive-url")
    parser.add_argument("--archive-file")
    parser.add_argument("--bump-version", action="store_true")
    args = parser.parse_args()
    if args.stage == "core":
        if not (args.tag and args.commit and args.archive_url):
            parser.error("--stage core requires --tag, --commit, and --archive-url")
        stage_core(args.tag, args.commit, args.archive_url, args.archive_file)
    else:
        stage_finalize(args.bump_version)


if __name__ == "__main__":
    main()
