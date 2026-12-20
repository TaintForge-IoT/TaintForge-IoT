"""Extend the read-only cold QEMU bundle with a verified tf-flow plugin."""
from pathlib import Path, PurePosixPath
import re

from .elf_runtime import DependencyResolver, ElfImage, copy_file
from .phase1_runtime import Phase1Runtime


_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
_LIB = "plugin/lib"


def _plugin(path, directory, manifest):
    if not _NAME.fullmatch(path.name):
        raise ValueError("invalid tf-flow plugin filename")
    runtime = Phase1Runtime.load(path)
    runtime.validate_qemu(directory / manifest["qemu"])
    image = ElfImage(path)
    if (image.target.arch != manifest["host_arch"] or image.target.file_type_id != 3
            or image.target.interpreter or image.dynamic()["rpath"]):
        raise ValueError("tf-flow requires a host shared object without DT_RPATH")
    return runtime


def add_plugin(directory: Path, manifest: dict, plugin: Path) -> None:
    runtime = _plugin(plugin.expanduser().absolute(), directory, manifest)
    relative = "plugin/" + runtime.plugin.name
    files = {row["path"]: row for row in manifest["files"]}

    def install(path, source, digest):
        target = directory / path
        copy_file(source, target, expected=digest)
        files[path] = {"path": path, "sha256": digest, "size": target.stat().st_size}

    # Keep the loader's existing search order. Reuse shared dependencies only
    # when QEMU and the selected plugin resolved the same bytes.
    libraries = manifest["library_path"]
    resolved = {}
    for path, item in files.items():
        file = PurePosixPath("/" + path)
        if str(file.parent) in libraries:
            resolved.setdefault(file.name, set()).add(item["sha256"])
    resolver = DependencyResolver(Path("/"), manifest["host_arch"])
    closure = resolver.closure([(runtime.plugin, str(runtime.plugin))])
    for row in closure[1:]:
        name = PurePosixPath(row["guest_path"]).name
        if not _NAME.fullmatch(name):
            raise ValueError("invalid tf-flow library filename")
        if name in resolved:
            if resolved[name] != {row["sha256"]}:
                raise ValueError(f"conflicting tf-flow library: {name}")
            continue
        source = Path(row["source"])
        if ElfImage(source).dynamic()["rpath"]:
            raise ValueError(f"unsupported DT_RPATH in tf-flow library: {name}")
        install(_LIB + "/" + name, source, row["sha256"])
        resolved[name] = {row["sha256"]}
        if "/" + _LIB not in libraries:
            libraries.append("/" + _LIB)
    install(relative, runtime.plugin, runtime.plugin_sha256)
    install(relative + ".runtime.json", runtime.manifest, runtime.manifest_sha256)
    manifest["files"] = sorted(files.values(), key=lambda row: row["path"])
    manifest["flow_plugin"] = {"path": relative, "build_id": runtime.build_id,
                               "sha256": runtime.plugin_sha256}


def verify_plugin(directory: Path, manifest: dict, names: set) -> None:
    binding = manifest.get("flow_plugin")
    if not isinstance(binding, dict) or set(binding) != {"path", "build_id", "sha256"}:
        raise ValueError("invalid tf-flow plugin binding")
    path = binding["path"]
    if (not isinstance(path, str) or path != "plugin/" + PurePosixPath(path).name
            or path not in names or path + ".runtime.json" not in names):
        raise ValueError("invalid tf-flow plugin inventory")
    runtime = _plugin(directory / path, directory, manifest)
    if binding["build_id"] != runtime.build_id or binding["sha256"] != runtime.plugin_sha256:
        raise ValueError("tf-flow plugin identity mismatch")
    if any(name.startswith(_LIB + "/") for name in names) and "/" + _LIB not in manifest["library_path"]:
        raise ValueError("tf-flow library directory is missing from loader search path")
