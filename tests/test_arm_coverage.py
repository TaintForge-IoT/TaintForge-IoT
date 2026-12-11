import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.run_unified_pipeline import parser, prepare
from taintforge_env import arm_coverage
from taintforge_env.arm_cold import observe
from tests.elf_fixture import write_elf


def tb(pc, cpu=0):
    return f"Trace {cpu}: 0x7f1000 [00000480/{pc:016x}/00000000/00000200] symbol\n".encode()


READ = b"11 read(0,0x2000,1) = 1\n"
EXIT = b"11 exit_group(2)\n"


class ArmCoverageTests(unittest.TestCase):
    def collect(self, *records):
        syscalls = io.BytesIO()
        result = arm_coverage.collect(io.BytesIO(b"".join(records)), syscalls, 0x1001, [(0x1000, 0x1020)])
        return result, syscalls.getvalue()

    def test_thumb_entry_eof_and_gaps(self):
        before = tb(0x1000) + tb(0x1002)
        calls = b"11 read(1,0x2000,8) = 4\n11 read(0,0x2000,1) = -1 errno=4\n"
        eof = b"11 readv(0,0x2000,1) = 0\n"
        result, log = self.collect(READ, before, calls, tb(0x1004), eof, tb(0x100a), tb(0x100a),
                                   tb(0x100e), tb(0x1020), tb(0x1008), EXIT)
        self.assertEqual(log, READ + calls + eof + EXIT)
        self.assertEqual(result["status"], "complete")
        self.assertEqual((result["entry_pc"], result["exit_code"]), (0x1000, 2))
        self.assertEqual(result["blocks"], [0x1008, 0x100a, 0x100e])
        self.assertEqual(result["edges"], [[0x100a, 0x100a], [0x100a, 0x100e]])

    def test_incomplete_measurements_are_distinct_from_empty_coverage(self):
        head = tb(0x1000) + READ
        cases = {
            "entry_not_seen": [tb(0x1002), READ, EXIT],
            "stdin_read_not_seen": [tb(0x1000), b"11 read(0,0,1) = -1 errno=9\n", EXIT],
            "no_payload_blocks_after_stdin": [head, tb(0x1020), EXIT],
            "unrecognized_tb_record": [head, b"Trace 0: broken\n", EXIT],
            "interrupted_control_flow": [head, tb(0x1004), b"--- SIGUSR1 ---\n", EXIT],
            "events_after_exit": [head, tb(0x1004), EXIT, tb(0x1006)],
            "exit_not_seen": [head, tb(0x1004)],
            "incomplete_trace_record": [head, tb(0x1004), EXIT.rstrip()],
        }
        for reason, records in cases.items():
            with self.subTest(reason=reason):
                result, _ = self.collect(*records)
                self.assertEqual(result, {"scope": arm_coverage.SCOPE, "status": "incomplete", "reason": reason})

    def test_multiple_contexts_never_form_edges(self):
        for extra in (tb(0x1004, 1), b"12 read(0,0,1) = 1\n", b"11 clone(0) = 12\n", b"11 execve(\"/app\",{})"):
            with self.subTest(extra=extra):
                result, _ = self.collect(tb(0x1000), READ, extra.rstrip() + b"\n", tb(0x1004), EXIT)
                self.assertEqual(result["reason"], "multiple_execution_contexts")
        result, _ = self.collect(tb(0x1000), READ, b"11 fork() = -1 errno=11\n", tb(0x1004), EXIT)
        self.assertEqual(result["status"], "complete")

    def test_limits_keep_the_remaining_syscall_stream(self):
        with patch.object(arm_coverage, "MAX_EDGES", 1):
            result, log = self.collect(tb(0x1000), READ, tb(0x1000), tb(0x1004), tb(0x1008), EXIT)
        self.assertEqual(result["reason"], "coverage_limit")
        self.assertEqual(log, READ + EXIT)
        long_call = b"11 write(2," + b"a" * arm_coverage.MAX_LINE + b",1) = 1\n"
        result, log = self.collect(tb(0x1000), READ, long_call, tb(0x1002), EXIT)
        self.assertEqual(result["reason"], "incomplete_trace_record")
        self.assertEqual(log, READ + long_call + EXIT)

    def test_capture_handles_wrapper_failure_before_opening_fifo(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "logs").mkdir()
            binary = write_elf(root / "test.elf", arch="arm")
            with arm_coverage.capture(root, binary):
                self.assertTrue((root / "logs/arm-trace.fifo").is_fifo())
            self.assertFalse((root / "logs/arm-trace.fifo").exists())
            self.assertEqual(json.loads((root / "config/arm_coverage.json").read_bytes())["reason"], "entry_not_seen")

    def test_cli_requires_rebuilt_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = write_elf(root / "input", arch="i386")
            args = parser().parse_args(["run", "--binary", str(binary), "--arm-coverage", "--out", str(root / "out")])
            with self.assertRaisesRegex(ValueError, "ARM32 --rebuilt-from"):
                prepare(args)
            self.assertFalse((root / "out").exists())

    def test_guest_exit_124_is_distinct_from_timeout_and_trace_exit_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            logs, config = root / "logs", root / "config"
            logs.mkdir()
            config.mkdir()
            for name in ("arm-stdout", "arm-stderr", "arm-timeout"):
                (logs / name).touch()
            (config / "arm-stdin.bin").touch()
            (logs / "qemu_strace.log").write_bytes(b"11 exit(124)\n")
            empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            expected = {"returncode": 124, "stdout_sha256": empty_hash, "stderr_sha256": empty_hash, "output_files": {}}
            rebuilt = {"rebuilt_sha256": "a" * 64, "replay": {"case": {"id": "test"}, "expected": expected}}
            plan = SimpleNamespace(arm_coverage=True, qemu_host_sha256="b" * 64)
            context = SimpleNamespace(execution_plan=plan, run_dir=root, execution_rootfs=root)
            coverage = {"scope": arm_coverage.SCOPE, "status": "complete", "exit_code": 124}
            (config / "arm_coverage.json").write_text(json.dumps(coverage))
            normal = observe(context, rebuilt, 124)
            self.assertTrue(normal["matched"])
            self.assertEqual(normal["coverage"], coverage)
            self.assertEqual(observe(context, rebuilt, 2)["coverage"]["reason"], "exit_mismatch")
            (logs / "arm-timeout").write_bytes(b"sending signal TERM\n")
            (logs / "qemu_strace.log").write_bytes(b"")
            expired = observe(context, rebuilt, 124)
            self.assertFalse(expired["matched"])
            self.assertTrue(expired["timed_out"])
            self.assertEqual(expired["coverage"]["reason"], "timeout")
