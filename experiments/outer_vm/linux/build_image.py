"""Build the offline ext4 guest and its direct-boot kernel and initramfs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from taintforge_env.elf_runtime import DependencyResolver

from .packages import HERE, QEMU_SOURCE, QEMU_SOURCE_SHA256, fetch_all, fetch_file, sha

PROJECT = HERE.parents[2]
SOURCE_PATHS = ("taintforge_env", "scripts", "experiments", "unpacker/test",
                "network/endpoint_observer.c", "samples/network_capsule_i386.S",
                "examples/network_session_tcp.json")
DISK_BYTES = 6 * 1024**3
FIRMWARE = ("bios-256k.bin", "linuxboot_dma.bin", "kvmvapic.bin")


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, **kwargs)


def copy_sources(root, pipeline=False, *, fork_file=False):
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", *SOURCE_PATHS], cwd=PROJECT)
    names = {os.fsdecode(p) for p in paths.split(b"\0") if p}
    # The patch can be applied without adding its new guest driver to the index.
    guest_files = {"experiments/outer_vm/linux/" + name for name in ("guest.py", "build_plugins.sh", "output.py")}
    if pipeline:
        guest_files.add("experiments/outer_vm/linux/build_pipeline.sh")
        names.add("tests/test_afl_warm_mounts.py")
    if fork_file:
        guest_files.update({"experiments/outer_vm/linux/fork_guest.py", "experiments/outer_vm/linux/fork_case.py"})
        names.update({"tests/phase2_fork_file.S", "taintforge_env/fork_file.py",
                      "unpacker/unpack.py", "unpacker/unpack_process.py", "unpacker/arm_image.py",
                      "unpacker/phase_timing.py", "unpacker/text_score.py", "unpacker/mvp/ct_elf.py"})
    names.add("taintforge_env/fork_selection.py")
    names.update(guest_files)
    hashes = {}
    for name in sorted(names):
        if name.startswith("experiments/outer_vm/") and name not in guest_files:
            continue
        src = PROJECT / name
        if src.is_symlink() or not src.is_file():
            raise ValueError(f"expected regular project input: {name}")
        dst = root / "opt/tf" / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        hashes[name] = sha(dst)
    return hashes


def prepare_plugins(root, out, *, warm=False):
    script = "build_pipeline.sh" if warm else "build_plugins.sh"
    logfile = "warm-build.log" if warm else "plugin-build.log"
    isolation = ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
                 "--net", "--pid", "--fork"]
    with (out / logfile).open("w") as log:
        try:
            result = subprocess.run([*isolation, "sh", HERE / "build_chroot.sh", root, script],
                                    stdout=log, stderr=subprocess.STDOUT)
        except (FileNotFoundError, PermissionError) as exc:
            print(exc, file=log)
            returncode = None
        else:
            returncode = result.returncode
            if returncode == 0:
                return "during_image_build", returncode
            print(f"{script} exited with status {returncode}.", file=log)
        print(f"Deferring {script} to the guest.", file=log)

    # build_plugins.sh creates this directory before compiling either plugin.
    # The guest uses its absence to decide whether it needs to build both.
    runtime = root / ("opt/tf-warm" if warm else "opt/tf-runtime")
    if runtime.exists():
        shutil.rmtree(runtime)
    print(f"The guest will run {script} (see {logfile}).", flush=True)
    return ("inside_pipeline_guest" if warm else "inside_each_guest"), returncode


def boot_files(root, directory):
    kernel, = root.glob("usr/lib/modules/*/vmlinuz")
    release = kernel.parent.name
    shutil.copyfile(kernel, directory / "vmlinuz")
    run("depmod", "-b", root, release)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        init = Path(tmp)
        for folder in ("bin", "dev", "proc", "sys", "newroot", "drivers"):
            (init / folder).mkdir()
        shutil.copy2(root / "usr/bin/busybox", init / "bin/busybox")
        modules = {}
        for driver in ("virtio_pci", "virtio_blk", "ext4"):
            lines = subprocess.check_output(["modprobe", "-C", "/dev/null", "-d", root, "-S",
                                             release, "--show-depends", driver], text=True)
            for line in lines.splitlines():
                if line.startswith("insmod "):
                    path = Path(line.split()[1])
                    if path not in modules:
                        name = path.name.removesuffix(".zst")
                        dst = init / "drivers" / name
                        if path.suffix == ".zst":
                            with dst.open("xb") as f:
                                run("zstd", "-qdco", "-", path, stdout=f)
                        else:
                            shutil.copyfile(path, dst)
                        modules[path] = name
        (init / "modules").write_text("".join(name + "\n" for name in modules.values()))
        shutil.copyfile(HERE / "init.sh", init / "init")
        (init / "init").chmod(0o755)
        run("bsdtar", "--format=newc", "--uid", "0", "--gid", "0", "-cf",
            directory / "initramfs", "-C", init, ".")
    return release


def build(directory, cache, out, *, pipeline=False, fork_file=False, rebuilt_file=False):
    previous_mask = os.umask(0o022)
    try:
        return build_image(directory, cache, out, pipeline=pipeline, fork_file=fork_file, rebuilt_file=rebuilt_file)
    finally:
        os.umask(previous_mask)


def build_image(directory, cache, out, *, pipeline=False, fork_file=False, rebuilt_file=False):
    fork_file = fork_file or rebuilt_file
    inputs = fetch_all(cache)
    if rebuilt_file:
        inputs.extend(fetch_all(cache, HERE / "upx.lock"))
    if pipeline or fork_file:
        inputs.extend(fetch_all(cache, HERE / "strace.lock"))
    if pipeline:
        inputs.extend(fetch_all(cache, HERE / "pipeline.lock"))
    with tempfile.TemporaryDirectory(dir=directory, prefix="tree-") as tmp:
        root = Path(tmp)
        for pkg in inputs:
            members = ["usr/bin/afl-fuzz"] if pkg.name.startswith("afl++-") else []
            run("bsdtar", "-xpf", pkg, "-C", root, "--no-same-owner", "--no-xattrs",
                "--no-acls", "--no-fflags", "--exclude", ".*",
                "--exclude", "usr/lib/dbus-daemon-launch-helper", *members)  # guest uses dbus-broker
        # The staging directory is private on the host. Its inode becomes /
        # in ext4; non-root guest services must be able to traverse it.
        root.chmod(0o755)
        if fork_file:
            tracer = "/usr/bin/strace"
            DependencyResolver(root, "x86_64").closure([(root / tracer.lstrip("/"), tracer)])
        sources = copy_sources(root, pipeline, fork_file=fork_file)
        plugin_build, host_returncode = prepare_plugins(root, out)
        if pipeline:
            archive = fetch_file(cache, QEMU_SOURCE, "qemu-11.0.1.tar.xz", QEMU_SOURCE_SHA256)
            staged = root / "opt/outer-input" / archive.name
            staged.parent.mkdir()
            shutil.copyfile(archive, staged)
            warm_mode, warm_rc = prepare_plugins(root, out, warm=True)
            pipeline_info = {"qemu_source": QEMU_SOURCE, "qemu_source_sha256": QEMU_SOURCE_SHA256,
                             "afl_fuzz_sha256": sha(root / "usr/bin/afl-fuzz"),
                             "packages_lock_sha256": sha(HERE / "pipeline.lock"),
                             "warm_build": warm_mode, "warm_build_returncode": warm_rc}
            if warm_mode == "during_image_build":
                pipeline_info["warm_qemu_sha256"] = sha(root / "opt/tf-warm/qemu-i386")
                staged.unlink()
            shutil.copyfile(HERE / "pipeline.lock", out / "pipeline.lock")
        runtime = [root / "usr/bin/qemu-i386"]
        if rebuilt_file:
            runtime.append(root / "usr/bin/upx")
        if fork_file:
            runtime.append(root / "usr/bin/strace")
        if plugin_build == "during_image_build":
            runtime.extend((root / "opt/tf-runtime").rglob("*.so"))
        runtime_hashes = {"/" + str(p.relative_to(root)): sha(p) for p in runtime}
        shutil.copyfile(HERE / "capsule.service", root / "etc/systemd/system/tf-capsule.service")
        # No package manager runs on the host against the guest tree. systemd
        # creates service users and runtime directories during normal boot.
        (root / "etc/machine-id").write_text("")
        release = boot_files(root, directory)
        (directory / "firmware").mkdir()
        for name in FIRMWARE:
            shutil.copyfile(root / "usr/share/qemu" / name, directory / "firmware" / name)
        disk = directory / "base.raw"
        with disk.open("xb") as stream:
            stream.truncate(DISK_BYTES)
        # Import tar metadata with guest uid/gid 0 even when run by an ordinary user.
        with subprocess.Popen(["tar", "--numeric-owner", "--owner=0", "--group=0", "-C", root,
                               "-cf", "-", "."], stdout=subprocess.PIPE) as archive:
            try:
                run("mke2fs", "-q", "-F", "-t", "ext4", "-m", "0", "-d", "-", disk,
                    stdin=archive.stdout)
            finally:
                archive.stdout.close()
            if archive.wait() != 0:
                raise RuntimeError("root filesystem archive failed")
    disk.chmod(0o400)
    tools = {}
    for name, flag in (("bsdtar", "--version"), ("tar", "--version"), ("mke2fs", "-V"),
                       ("depmod", "--version"), ("modprobe", "--version"), ("zstd", "--version")):
        tools[name] = subprocess.check_output([name, flag], stderr=subprocess.STDOUT, text=True).splitlines()[0]
    info = {"base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=PROJECT, text=True).strip(),
            "runner_sha256": sha(PROJECT / "scripts/check_outer_linux.py"),
            "controller_source_sha256": sha(PROJECT / "scripts/check_outer_vm.py"),
            "plugin_build": plugin_build, "host_plugin_build_returncode": host_returncode,
            "runtime_sha256": runtime_hashes, "kernel_release": release, "disk_bytes": DISK_BYTES, "host_build_tools": tools,
            "images_sha256": {p: sha(directory / p) for p in ("base.raw", "vmlinuz", "initramfs")},
            "firmware_sha256": {p: sha(directory / "firmware" / p) for p in FIRMWARE},
            "packages_lock_sha256": sha(HERE / "packages.lock"), "project_files_sha256": sources,
            "recipe_sha256": {name: sha(HERE / name) for name in
                ("init.sh", "build_image.py", "packages.py", "capsule.service", "guest.py",
                 "build_plugins.sh", "build_chroot.sh", "lifecycle.py", "recovery.py", "output.py")}}
    shutil.copyfile(HERE / "packages.lock", out / "packages.lock")
    if fork_file:
        info["recipe_sha256"]["fork_evidence.py"] = sha(HERE / "fork_evidence.py")
    if rebuilt_file:
        for name in ("upx.lock", "rebuilt_fork_evidence.py"):
            info["recipe_sha256"][name] = sha(HERE / name)
        shutil.copyfile(HERE / "upx.lock", out / "upx.lock")
    if pipeline or fork_file:
        info["recipe_sha256"]["strace.lock"] = sha(HERE / "strace.lock")
        shutil.copyfile(HERE / "strace.lock", out / "strace.lock")
    if pipeline:
        info["pipeline"] = pipeline_info
        info["recipe_sha256"]["build_pipeline.sh"] = sha(HERE / "build_pipeline.sh")
    (out / "build.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    return info
