"""Keep a disposable chroot until all of its private mounts have gone away."""

from pathlib import Path
import os
import sys
from tempfile import TemporaryDirectory
from ctl_fixture import offline


def in_chroot(suite):
    def inside():
        base = Path(os.environ["CFR_CHROOT_TEST"])
        assert base.is_absolute() and base.is_dir() and not any(base.iterdir())
        suite(base)

    if len(sys.argv) == 1:
        with TemporaryDirectory() as tmp:
            os.environ["CFR_CHROOT_TEST"] = tmp
            offline(inside)
    else:
        offline(inside)
