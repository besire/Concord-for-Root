"""Exercise release checks against disposable, deliberately damaged inputs."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

import prepare_core
import release_guard as guard
import source

ALPHA4 = "c4975457f66fcc957319c0d3a96986442805bf15cd63cbc0433fa89d230ebd91"
REFERENCE = "cb20eb9a7a054212b74f55142e5b433e743d726e978865df90d9ad907412f8c6"


def rejects(action, *args, detail=None):
    try:
        action(*args)
    except (AssertionError, ValueError) as error:
        if detail:
            assert detail in str(error), (action.__name__, str(error))
    else:
        raise AssertionError("accepted modified " + action.__name__)


def inputs(work):
    fixture = work / "tree"
    data = b"hello\n"
    stamp = sha256(f"644 {sha256(data).hexdigest()}  file.rs\n".encode()).hexdigest()

    def create():
        prepare_core.materialize(fixture, [("file.rs", data, 0o644)], stamp)

    with patch.object(prepare_core, "WORK", work), patch.object(guard, "WORK", work):
        create()
        create()
        assert guard.verify_tree("tree", stamp) == 1
        file = fixture / "file.rs"
        file.chmod(0o755)
        rejects(create, detail="modified input")
        rejects(guard.verify_tree, "tree", stamp)
        file.chmod(0o644)
        file.write_bytes(b"modified")
        rejects(create, detail="modified input")
        assert file.read_bytes() == b"modified"
        rejects(guard.verify_tree, "tree", stamp)
        file.write_bytes(data)
        for name in (
            "go.mod",
            "go.sum",
            "extra.go",
            "go.work",
            "go.work.sum",
            "helper.SO",
        ):
            extra = fixture / name
            extra.write_bytes(b"unexpected")
            rejects(create, detail="untracked files")
            rejects(guard.verify_tree, "tree", stamp)
            extra.unlink()
        alias = fixture / "alias"
        alias.symlink_to(file)
        rejects(create, detail="link in source tree")
        rejects(guard.verify_tree, "tree", stamp)
        assert file.read_bytes() == data
        alias.unlink()
        (work / "tree.inputs").write_bytes(b"changed")
        rejects(guard.verify_tree, "tree", stamp)
        rejects(
            prepare_core.materialize,
            fixture,
            [("file.rs", data, 0o644)],
            "0" * 64,
            detail="tree hash",
        )
        fake = work / "archive.tgz"
        fake.write_bytes(b"bad")
        rejects(next, prepare_core.files(fake), detail="archive hash")
    print(
        "PASS prepared tree integrity, permissions, links, extra files, archive and input hash drift"
    )


def release(work):
    fixture = work / "source"
    for f in source.sources():
        target = fixture / f.relative_to(source.ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, target)
    dist = fixture / "dist"
    with patch.object(source, "ROOT", fixture), patch.object(guard, "DIST", dist):
        source.check_locks()
        for name in (
            "tools/prepare_core.py",
            "tools/prepare_native.py",
            "controller/Cargo.lock",
        ):
            path = fixture / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            rejects(source.check_locks, detail=name)
            path.write_bytes(original)
        (fixture / "PLAN.md").write_text("Updated public roadmap")
        source.check_locks()
        assert list(source.sources())
        extra = fixture / "tools/private.py"
        extra.write_bytes(b"pass")
        rejects(list, source.sources(), detail="source.list differs")
        extra.unlink()
        helper = fixture / "tools/preview.py"
        helper.unlink()
        helper.symlink_to(fixture / "tools/package.py")
        rejects(list, source.sources())
        assert "build.json" in guard.check_directory()
        for name in ("alpha.4.zip", "unexpected.apk", "ctl"):
            extra = dist / name
            extra.touch()
            rejects(guard.check_directory, detail=name)
            extra.unlink()
        (dist / "SHA256SUMS").symlink_to(dist / "build.json")
        rejects(guard.check_directory, detail="SHA256SUMS")
        old = work / "rejected.zip"
        shutil.copyfile(source.DIST / f"{source.NAME}-arm64.zip", old)
        guard.archive(old, guard.MODULE)
        with ZipFile(old, "a") as z:
            z.writestr("bin/guardian", b"unexpected")
        rejects(guard.archive, old, guard.MODULE)
    print(
        "PASS locked scripts, unreviewed sources, stray deliverables and extra module executable rejected"
    )


def binary(work):
    alpha4 = Path(os.environ["CFR_ALPHA4_ZIP"])
    reference = Path(os.environ["CFR_ALPHA4_CTL"])
    assert source.digest(alpha4) == ALPHA4
    assert source.digest(reference) == REFERENCE
    rejects(guard.check_executable, reference, False, detail="Go buildinf")
    target = work / "alpha4"
    with ZipFile(alpha4) as z:
        target.write_bytes(z.read("bin/ctl"))
    rejects(guard.check_executable, target, True, detail="Go buildinf")
    clean = (guard.WORK / "ctl-android").read_bytes()
    for marker in guard.RUNTIME + guard.LOADER:
        target.write_bytes(clean + marker)
        rejects(guard.check_executable, target, True, detail=str(marker))
    print(
        "PASS both real alpha.4 controllers and every individual runtime or loader signature rejected"
    )


def main():
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    with TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        inputs(tmp)
        release(tmp)
        binary(tmp)


if __name__ == "__main__":
    main()
