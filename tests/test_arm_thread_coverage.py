import io
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.run_unified_pipeline import parser, prepare
from taintforge_env import arm_cold, arm_coverage as single, arm_thread_coverage as mt
from taintforge_env.elf_runtime import ElfImage, canonical_hash
from taintforge_env.arm_cold import _coverage_context
from taintforge_env.unified_runtime import UnifiedRuntimeError


def tb(cpu, pc):
    return f"Trace {cpu}: 0x1234 [00800480/{pc:016x}/00000000/00000200] \n".encode()


def clone(tid):
    return f"11 clone(CLONE_VM|CLONE_SIGHAND|CLONE_THREAD,child_stack=0x2000) = {tid}\n".encode()


ENTRY = tb(0, 0x1000)
READ = b"11 read(0,0xbeef,4096) = 21\n"
END = b"11 exit_group(0)\n"
LEADER = ENTRY + READ + tb(0, 0x1004) + clone(21) + tb(0, 0x1006) + END
WORKER = tb(1, 0x1010) + tb(1, 0x1012) + b"21 exit(0)\n"
WAIT = b"21 futex(0xc0,FUTEX_PRIVATE_FLAG|FUTEX_WAIT,2,NULL,0x234,0)"
RANGES = [(0x1000, 0x1100)]


def collect(parts, rc=0, selected=None):
    return mt.collect_threads(parts, 0x1001, RANGES, returncode=rc, input_file=selected)


@unittest.skipUnless(platform.libc_ver()[0] == "glibc" and shutil.which("gcc"), "requires glibc and gcc")
class ArmThreadRuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bundle = self.root / "runtime"

    def build(self, arch="arm", *, static=False):
        qemu = self.root / ("qemu-" + arch)
        flags = ["-static", "-nostdlib"] if static else ["-Wl,--as-needed"]
        source = b"void _start(void) {}" if static else b"int main(void) { return 0; }"
        subprocess.run(["gcc", *flags, "-x", "c", "-", "-o", qemu], input=source, check=True)
        self.assertNotIn("libgcc_s.so.1", ElfImage(qemu).dynamic()["needed"])
        with patch.object(arm_cold, "subprocess") as proc:
            help_text = f"Linux CPU emulator (compiled for {arch} emulation)".encode()
            proc.run.return_value = subprocess.CompletedProcess([], 0, stdout=help_text)
            return arm_cold.build_bundle(self.bundle, qemu, arch=arch)

    def test_dynamic_qemu_includes_host_unwinder_and_verifies_hash(self):
        m = self.build()
        digest = m["bundle_sha256"]
        arm_cold.verify_bundle(self.bundle, digest, threads=True)
        lib = next(self.bundle / f["path"] for f in m["files"] if f["path"].endswith("/libgcc_s.so.1"))
        self.assertEqual(ElfImage(lib).target.arch, m["host_arch"])
        lib.chmod(0o644)
        lib.write_bytes(b"changed")
        with self.assertRaisesRegex(UnifiedRuntimeError, "runtime file changed"):
            arm_cold.verify_bundle(self.bundle, digest, threads=True)

    def test_old_bundle_cannot_resume_thread_measurement(self):
        m = self.build()
        del m["bundle_sha256"]
        for item in list(m["files"]):
            if item["path"].endswith("/libgcc_s.so.1"):
                (self.bundle / item["path"]).unlink()
                m["files"].remove(item)
        m["bundle_sha256"] = canonical_hash(m)
        (self.bundle / "bundle.json").write_text(json.dumps(m))
        arm_cold.verify_bundle(self.bundle, m["bundle_sha256"])
        with self.assertRaisesRegex(ValueError, "libgcc_s"):
            arm_cold.verify_bundle(self.bundle, m["bundle_sha256"], threads=True)

    def test_static_qemu_stays_self_contained(self):
        m = self.build(static=True)
        self.assertEqual([x["path"] for x in m["files"]], ["bin/qemu-arm"])
        arm_cold.verify_bundle(self.bundle, m["bundle_sha256"], threads=True)

    def test_i386_bundle_unchanged(self):
        m = self.build("i386")
        self.assertFalse(any(f["path"].endswith("/libgcc_s.so.1") for f in m["files"]))


class ArmThreadsTests(unittest.TestCase):
    def incomplete(self, parts, reason, **kw):
        report = collect(parts, **kw)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["reason"], reason)
        self.assertFalse({"blocks", "edges", "threads", "block_count", "edge_count"} & report.keys())

    def test_exact_union_no_edges_between_threads(self):
        main = LEADER.replace(END, clone(15) + tb(0, 0x1008) + END)
        other = tb(2, 0x1012) + tb(2, 0x1014) + b"15 exit(8)\n"
        parts = {15: other, 21: WORKER, 11: main}
        report = collect(parts)
        self.assertEqual(report, collect(dict(reversed(list(parts.items())))))
        self.assertEqual([x["tid"] for x in report["threads"]], [11, 21, 15])
        self.assertEqual(
            report["edges"], [[0x1004, 0x1006], [0x1006, 0x1008], [0x1010, 0x1012], [0x1012, 0x1014]]
        )
        self.assertEqual(report["block_count"], 6)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["entry_pc"], 0x1000)

    def test_reused_worker_cpu_has_fresh_predecessor(self):
        main = LEADER.replace(END, clone(22) + END)
        other = tb(1, 0x1014) + tb(1, 0x1016) + b"22 exit(0)\n"
        metric = collect({11: main, 21: WORKER, 22: other})
        self.assertNotIn([0x1012, 0x1014], metric["edges"])
        self.assertEqual(len(metric["edges"]), 3)

    def test_file_read_before_clone_including_eof(self):
        before = (
            b'11 openat(AT_FDCWD,"in.lz4",O_RDONLY) = 4\n'
            + READ
            + tb(0, 0x1020)
            + b"11 read(4,0,4096) = 0\n"
        )
        m = collect({11: LEADER.replace(READ, before), 21: WORKER}, selected="/in.lz4")
        self.assertEqual(m["first_read"], {"syscall": "read", "fd": 4, "bytes": 0})
        self.assertNotIn(0x1020, m["blocks"])
        self.incomplete(
            {11: ENTRY + READ + tb(0, 0x1020) + END}, "file_read_not_seen", selected="/missing"
        )

    def test_reject_ambiguous_window_or_creation(self):
        for event, reason in [
            (clone(21), "thread_before_input"),
            (b"11 fork() = 21\n", "unsupported_process_creation"),
            (b'11 execve("/app",{})\n', "unsupported_process_creation"),
            (b"11 clone(CLONE_VM) = 21\n", "unsupported_process_creation"),
            (b"11 clone3(0,0) = 21\n", "unsupported_process_creation"),
        ]:
            with self.subTest(event=event):
                self.incomplete({11: ENTRY + event + READ + tb(0, 0x1004) + END, 21: WORKER}, reason)
        self.incomplete(
            {11: LEADER, 21: WORKER.replace(b"21 exit", clone(33).replace(b"11 ", b"21 ") + b"21 exit")},
            "nested_thread_creation",
        )

    def test_no_missing_or_duplicate_tid(self):
        self.incomplete({11: LEADER}, "thread_inventory_mismatch")
        self.incomplete(
            {11: LEADER.replace(END, clone(21) + END), 21: WORKER}, "thread_inventory_mismatch"
        )
        self.incomplete(
            {11: LEADER, 21: WORKER, 22: tb(2, 0x1020) + b"22 exit(0)\n"}, "thread_inventory_mismatch"
        )
        self.incomplete({11: LEADER, 21: WORKER.replace(b"21 exit", b"23 exit")}, "mixed_tid_shard")
        self.incomplete({11: LEADER, 21: tb(2, 0x1014) + WORKER}, "mixed_cpu_shard")

    def test_terminal_group_wait_is_explicit(self):
        for kind in (b"WAIT", b"WAKE"):
            m = collect(
                {
                    11: LEADER.replace(b"exit_group(0)", b"exit_group(26)"),
                    21: tb(1, 0x1010) + WAIT.replace(b"WAIT", kind),
                },
                26,
            )
            self.assertEqual(m["exit_code"], 26)
            self.assertEqual(m["threads"][1]["termination"], "pending_futex")
        self.incomplete({11: LEADER, 21: tb(1, 0x1010) + WAIT[:-1]}, "incomplete_trace_record")
        self.incomplete({11: LEADER, 21: tb(1, 0x1010)}, "exit_not_seen")
        self.incomplete({11: LEADER, 21: tb(1, 0x1010) + WAIT}, "exit_mismatch", rc=26)
        self.incomplete({11: LEADER[: -len(END)], 21: tb(1, 0x1010) + WAIT}, "exit_not_seen")

    def test_cancelled_tb_is_not_counted(self):
        stop = b"Stopped execution of TB chain before 0x1234 [0000000000001012] \n"
        m = collect({11: LEADER, 21: WORKER.split(b"21 exit")[0] + stop})
        self.assertNotIn(0x1012, m["blocks"])
        self.assertEqual(m["threads"][1]["termination"], "stopped_before_tb")
        self.incomplete({11: LEADER, 21: tb(1, 0x1010) + stop}, "unmatched_tb_stop")

    def test_bad_trace_and_limit_withhold_sets(self):
        for suffix, reason in [
            (b"Trace 1: broken\n", "unrecognized_tb_record"),
            (b"--- SIGUSR1 ---\n", "interrupted_control_flow"),
            (b"21 exit(0)\n" + tb(1, 0x1018), "events_after_exit"),
            (b"21 exit_group(0)\n", "unsupported_thread_exit"),
        ]:
            self.incomplete({11: LEADER, 21: tb(1, 0x1010) + suffix}, reason)
        for obj, key in [
            (mt, "MAX_THREADS"),
            (mt, "MAX_BYTES"),
            (single, "MAX_BLOCKS"),
            (single, "MAX_EDGES"),
        ]:
            with self.subTest(limit=key), patch.object(obj, key, 1):
                self.assertEqual(collect({11: LEADER, 21: WORKER})["status"], "incomplete")

    def test_dedup_and_gap(self):
        w = tb(1, 0x1004) + tb(1, 0x1006) + tb(1, 0x2000) + tb(1, 0x1008) + b"21 exit(0)\n"
        r = collect({11: LEADER, 21: w})
        self.assertEqual(r["edge_count"], 1)
        self.assertEqual(r["block_count"], 3)
        self.assertEqual(
            r["threads"][1]["sets_sha256"],
            canonical_hash({"blocks": [0x1004, 0x1006, 0x1008], "edges": [[0x1004, 0x1006]]}),
        )

    def test_single_thread_matches_existing_sendfile_scope(self):
        data = (
            ENTRY
            + b"11 clone(0) = -1 errno=11\n11 sendfile(1,0,NULL,5) = 5\n"
            + tb(0, 0x1004)
            + tb(0, 0x1008)
            + END
        )
        r = collect({11: data})
        standard = single.collect(io.BytesIO(data), io.BytesIO(), 0x1001, RANGES)
        self.assertEqual(standard["status"], "complete")
        self.assertEqual(standard, {k: r[k] for k in standard})

    def test_archive_export_and_streams(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "logs").mkdir()
            (p / "config").mkdir()
            raw = p / "split"
            raw.mkdir()
            for tid, content in [(11, LEADER), (21, WORKER)]:
                (raw / f"thread-{tid}.log").write_bytes(content)
            setup, cleanup, export, dest = mt.sandbox_logs(p)
            subprocess.run(["bash", "-n", "-c", setup + "\n" + export + cleanup], check=True)
            self.assertTrue(dest.endswith("/thread-%d.log"))
            subprocess.run(
                ["bash", "-c", export], env={"TF_THREADS": str(raw), "PATH": "/usr/bin:/bin"}, check=True
            )
            img = SimpleNamespace(
                segments=[SimpleNamespace(kind=1, flags=5, address=0x1000, file_size=256)],
                target=SimpleNamespace(entry_point=0x1001),
            )
            ctx = SimpleNamespace(
                run_dir=p,
                host_binary=p / "test.elf",
                execution_plan=SimpleNamespace(arm_coverage_file=None),
            )
            with patch("taintforge_env.elf_runtime.ElfImage", return_value=img):
                mt.finish_capture(ctx, 0)
            self.assertEqual(json.loads((p / "config/arm_coverage.json").read_bytes())["thread_count"], 2)
            self.assertEqual((p / "logs/qemu_strace.log").read_bytes(), READ + clone(21) + END)
            self.assertEqual((p / "logs/arm-worker-21.strace").read_bytes(), b"21 exit(0)\n")

    def test_reject_unexpected_members(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "logs.tar"
            for name in ("../bad", "./sub/thread-2.log", "./thread-02.log", "./thread-2.log"):
                with tarfile.open(path, "w") as archive:
                    t = tarfile.TarInfo(name)
                    if name == "./thread-2.log":
                        t.type = tarfile.SYMTYPE
                        t.linkname = "bad"
                    archive.addfile(t)
                with self.assertRaises(mt._Incomplete):
                    mt._read_archive(path)

    def test_cli_and_context_separation(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "ARM32"):
                prepare(
                    parser().parse_args(["run", "--arm-coverage-threads", "--out", str(Path(td) / "new")])
                )
        case = {"argv": [], "files": {}}
        r = dict(qemu_sha256="a", rebuilt_sha256="b", stdin_sha256="c", coverage={"scope": single.SCOPE})
        old = _coverage_context("/app", "lz4", case, r)
        r["coverage"]["thread_policy"] = mt.POLICY
        self.assertNotEqual(old["sha256"], _coverage_context("/app", "lz4", case, r)["sha256"])
