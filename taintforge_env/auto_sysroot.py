"""Build the minimal base filesystem for a single Phase 2 run."""
import os
from pathlib import Path
import stat

from .models import TaintLog
from .validators import validate_arch


def create_auto_sysroot(out_dir: Path, taint: TaintLog) -> Path:
    arch = validate_arch(taint.arch)
    sysroot = out_dir / "base-sysroot"
    if sysroot.resolve() != sysroot.absolute():
        raise ValueError(f"Invalid automatic sysroot path: {sysroot}")
    sysroot.mkdir(mode=0o700)

    dirs = [
        "bin",
        "sbin",
        "lib",
        "lib32",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/lib32",
        "etc",
        "proc",
        "sys",
        "dev",
        "tmp",
        "var",
        "var/run",
        "run",
    ]

    for d in dirs:
        path = sysroot / d
        path.mkdir(parents=True, exist_ok=True)

    os.chmod(sysroot / "tmp", 0o1777)

    (sysroot / "etc" / "hosts").write_text(
        "127.0.0.1 localhost\n",
        encoding="utf-8",
    )

    (sysroot / "etc" / "hostname").write_text(
        "iot-device\n",
        encoding="utf-8",
    )

    (sysroot / "etc" / "resolv.conf").write_text(
        "nameserver 127.0.0.1\n",
        encoding="utf-8",
    )

    # Create basic device nodes when running as root.
    # If not root, skip: many static smoke tests do not need them.
    devices = [
        ("null", 0o666, 1, 3),
        ("zero", 0o666, 1, 5),
        ("random", 0o666, 1, 8),
        ("urandom", 0o666, 1, 9),
    ]

    for name, mode, major, minor in devices:
        dev_path = sysroot / "dev" / name
        if dev_path.exists():
            continue

        try:
            os.mknod(
                dev_path,
                stat.S_IFCHR | mode,
                os.makedev(major, minor),
            )
        except PermissionError:
            pass
        except FileExistsError:
            pass

    marker = sysroot / ".taintforge-auto-sysroot"
    marker.write_text(
        f"auto-generated minimal sysroot for arch={arch}\n"
        f"library_dependencies={len(taint.library_dependencies)}\n",
        encoding="utf-8",
    )

    return sysroot
