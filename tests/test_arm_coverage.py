import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.run_unified_pipeline import parser, prepare
from taintforge_env import arm_cold, arm_coverage
from taintforge_env.arm_cold import observe
from tests.elf_fixture import write_elf


def tb(pc, cpu=0):
    return f"Trace {cpu}: 0x7f1000 [00000480/{pc:016x}/00000000/00000200] symbol\n".encode()


READ = b"11 read(0,0x2000,1) = 1\n"
EXIT = b"11 exit_group(2)\n"


class FileCoverageTests(unittest.TestCase):
    def collect(self, *records, selected="./in.hex"):
        syscalls = io.BytesIO()
        result = arm_coverage.collect(io.BytesIO(b"".join(records)), syscalls, 0x1001, [(0x1000, 0x1020)], selected)
        self.assertEqual(syscalls.getvalue(), b"".join(r for r in records if not r.startswith(b"Trace ")))
        return result

    def test_sendfile_uses_input_after_descriptor_reuse(self):
        events = (tb(0x1000), b'11 open("a",O_RDONLY) = 4\n',
                  b"11 sendfile64(1,4,0,16777216,16777216,0) = 2\n", tb(0x1002),
                  b"11 close(4) = 0\n", b'11 open("b",O_RDONLY) = 4\n',
                  b"11 sendfile64(1,4,0,16777216,16777216,0) = 3\n", tb(0x1008), tb(0x100c), EXIT)
        first = self.collect(*events, selected="/a")
        second = self.collect(*events, selected="/b")
        self.assertEqual(first["blocks"], [0x1002, 0x1008, 0x100c])
        self.assertEqual(first["first_read"], {"syscall": "sendfile64", "fd": 4, "bytes": 2})
        self.assertEqual(second["edges"], [[0x1008, 0x100c]])
        self.assertEqual(second["first_read"], {"syscall": "sendfile64", "fd": 4, "bytes": 3})

    def test_sendfile_only_matches_the_selected_source(self):
        opened = b'11 open("in.hex",O_RDONLY) = 4\n'
        calls = (b"11 sendfile(4,5,0,8) = 4\n", b"11 sendfile64(1,4,0,8) = -1 errno=22\n",
                 b"11 sendfile(1,4,0,0) = 0\n", b"11 sendfile(1,4,0,8) = 9\n")
        result = self.collect(tb(0x1000), opened, *calls, tb(0x1002), EXIT)
        self.assertEqual(result["reason"], "file_read_not_seen")
        result = self.collect(tb(0x1000), opened, b"11 dup(4) = 7\n", b"11 close(4) = 0\n",
                              b"11 sendfile(1, 7, NULL, 0x10) = 0\n", tb(0x1008), EXIT)
        self.assertEqual(result["first_read"], {"syscall": "sendfile", "fd": 7, "bytes": 0})

    def test_sendfile_before_entry_and_stale_fd_are_ignored(self):
        call = b"11 sendfile64(1,4,0,16) = 8\n"
        result = self.collect(b'11 open("in.hex",O_RDONLY) = 4\n', call, tb(0x1000),
                              b"11 close(4) = 0\n", b'11 open("other",O_RDONLY) = 4\n',
                              call, tb(0x1004), EXIT)
        self.assertEqual(result["reason"], "file_read_not_seen")

    def test_only_a_read_of_the_open_file_starts_coverage(self):
        open_file = b'11 openat(AT_FDCWD,"in.hex",O_RDONLY) = 5\n'
        failed = b"11 read(5,0x2000,1) = -1 errno=4\n"
        result = self.collect(open_file, tb(0x1000), READ, tb(0x1002), failed, tb(0x1004),
                              b"11 read(5,0x2000,7) = 6\n", tb(0x1008), tb(0x100a), EXIT)
        self.assertEqual((result["status"], result["input_file"], result["scope"]),
                         ("complete", "/in.hex", arm_coverage.FILE_SCOPE))
        self.assertEqual(result["first_read"], {"syscall": "read", "fd": 5, "bytes": 6})
        self.assertEqual(result["blocks"], [0x1008, 0x100a])
        self.assertEqual(result["edges"], [[0x1008, 0x100a]])

    def test_dup_close_ranges_and_eof(self):
        result = self.collect(tb(0x1000), b'11 open("/in.hex",O_RDONLY) = 4\n',
                              b"11 fcntl64(4,F_DUPFD_CLOEXEC,7) = 7\n", b"11 dup3(7,8,O_CLOEXEC) = 8\n",
                              b"11 close_range(4,7,0) = 0\n", b"11 close_range(8,4294967295,4) = 0\n",
                              b'11 open("other",O_RDONLY) = 4\n', b"11 read(4,0,1) = 1\n", tb(0x1002),
                              b"11 readv(8,0x2000,1) = 0\n", tb(0x1006), EXIT)
        self.assertEqual(result["blocks"], [0x1006])
        self.assertEqual(result["first_read"], {"syscall": "readv", "fd": 8, "bytes": 0})

    def test_no_stale_binding_after_fd_replacement(self):
        opened = b'11 open("in.hex",O_RDONLY) = 4\n'
        other = b'11 open("other",O_RDONLY) = 3\n'
        for replacement in ([b"11 dup2(3,4) = 4\n"], [b"11 close(4) = 0\n", b'11 open("other",O_RDONLY) = 4\n'],
                            [b"11 close_range(4,6,0) = 0\n", b"11 dup(3) = 4\n"]):
            with self.subTest(replacement=replacement):
                result = self.collect(tb(0x1000), opened, other, *replacement, b"11 read(4,0,4) = 4\n", tb(0x1002), EXIT)
                self.assertEqual(result["reason"], "file_read_not_seen")
                self.assertNotIn("blocks", result)

    def test_dirfd_survives_chdir_and_failed_dup2(self):
        result = self.collect(tb(0x1000), b'11 open("/",O_DIRECTORY) = 5\n', b'11 chdir("/other") = 0\n',
                              b'11 openat(AT_FDCWD,"in.hex",O_RDONLY) = 6\n', b"11 read(6,0,1) = 1\n", tb(0x1002),
                              b'11 openat(5,"./in.hex",O_RDONLY) = 4\n', b"11 dup2(99,4) = -1 errno=9\n",
                              b"11 pread64(4,0x2000,1,0) = 1\n", tb(0x100a), EXIT)
        self.assertEqual(result["first_read"], {"syscall": "pread64", "fd": 4, "bytes": 1})
        self.assertEqual(result["blocks"], [0x100a])

    def test_missing_and_literal_pathnames_do_not_match(self):
        for op in (b'11 openat(AT_FDCWD,"in.hex",O_RDONLY) = -1 errno=2\n',
                   b'11 open("sub/in.hex",O_RDONLY) = 5\n', b'11 open("\\x69n.hex",O_RDONLY) = 5\n'):
            with self.subTest(op=op):
                result = self.collect(tb(0x1000), op, b"11 read(5,0,1) = 1\n", READ, tb(0x1002), EXIT)
                self.assertEqual(result, {"status": "incomplete", "scope": arm_coverage.FILE_SCOPE,
                                          "input_file": "/in.hex", "reason": "file_read_not_seen"})

    def test_unknown_context_and_openat2_resolution(self):
        for call in (b"11 Unknown syscall 500\n", b'11 open("in.hex",O_RDONLY <unfinished ...>\n',
                     b"9" * 5000 + b' open("in.hex",O_RDONLY) = 5\n',
                     b'11 openat2(7,"/in.hex",{O_RDONLY,RESOLVE_IN_ROOT},24) = 5\n'):
            result = self.collect(tb(0x1000), call, b"11 read(5,0,1) = 1\n", tb(0x1002), EXIT)
            self.assertEqual(result["reason"], "file_context_unknown")
        result = self.collect(tb(0x1000), b'11 openat2(AT_FDCWD,"in.hex",{O_RDONLY,0},24) = 5\n',
                              b"11 read(5,0,1) = 1\n", tb(0x1002), EXIT)
        self.assertEqual(result["status"], "complete")

    def test_cli_rejects_an_invalid_selector_before_creating_a_session(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out"
            for value in ("", "/", "../in.hex", "//in.hex"):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "guest pathname"):
                    prepare(parser().parse_args(["run", "--arm-coverage-file", value, "--out", str(out)]))
            self.assertFalse(out.exists())


class ArmCoverageTests(unittest.TestCase):
    def collect(self, *records):
        syscalls = io.BytesIO()
        result = arm_coverage.collect(io.BytesIO(b"".join(records)), syscalls, 0x1001, [(0x1000, 0x1020)])
        return result, syscalls.getvalue()

    def test_stdin_sendfile_starts_after_success_and_keeps_log(self):
        for name in (b"sendfile64", b"sendfile"):
            with self.subTest(name=name):
                call = b"11 " + name + b"(1,0,0,16777216,16777216,0) = 8\n"
                failed = b"11 sendfile64(1,0,0,8) = -1 errno=22\n"
                result, log = self.collect(call, tb(0x1000), failed, tb(0x1004), call,
                                           tb(0x1008), READ, tb(0x100a), EXIT)
                self.assertEqual(result["first_read"], {"syscall": name.decode(), "fd": 0, "bytes": 8})
                self.assertEqual(result["edges"], [[0x1008, 0x100a]])
                self.assertEqual(log, call + failed + call + READ + EXIT)

    def test_stdin_sendfile_distinguishes_eof_from_zero_count_and_wrong_source(self):
        for args in (b"0,5,0,8", b"1,8,0,8", b"1,0,0,0", b"1,0,0", b"1,0,0,?", b"1,0,0," + b"9"*5000):
            result, _ = self.collect(tb(0x1000), b"11 sendfile( " + args + b") = 0\n", tb(0x1004), EXIT)
            self.assertEqual(result["reason"], "stdin_read_not_seen")
        eof = b"11 sendfile64(1,0,0,64) = 0\n"
        result, _ = self.collect(tb(0x1000), eof, tb(0x1006), EXIT)
        self.assertEqual(result["first_read"], {"syscall": "sendfile64", "fd": 0, "bytes": 0})
        self.assertEqual(result["blocks"], [0x1006])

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
            rebuilt = {"rebuilt_sha256": "a" * 64, "replay": {"case": {"id": "test"}, "expected": expected,
                                                             "argv0": "sample"}}
            plan = SimpleNamespace(arm_coverage=True, qemu_host_sha256="b" * 64)
            context = SimpleNamespace(execution_plan=plan, run_dir=root, execution_rootfs=root,
                                      guest_binary="/bin/sample.elf")
            coverage = {"scope": arm_coverage.SCOPE, "status": "complete", "exit_code": 124,
                        "blocks": [256, 260], "edges": [[256, 260]]}
            (config / "arm_coverage.json").write_text(json.dumps(coverage))
            normal = observe(context, rebuilt, 124)
            self.assertTrue(normal["matched"])
            self.assertEqual(normal["coverage"], coverage)
            (config / "arm_coverage.json").write_text(json.dumps({**coverage, "edges": [[260, 256]]}))
            other = observe(context, rebuilt, 124)
            self.assertEqual(normal["coverage_context"], other["coverage_context"])
            self.assertNotEqual(normal["coverage_sets_sha256"], other["coverage_sets_sha256"])
            mismatch = observe(context, rebuilt, 2)
            self.assertEqual(mismatch["coverage"]["reason"], "exit_mismatch")
            self.assertNotIn("coverage_sets_sha256", mismatch)
            plan.arm_coverage = False
            stock = observe(context, rebuilt, 124)
            self.assertNotIn("coverage_context", stock)
            self.assertNotIn("coverage_sets_sha256", stock)
            plan.arm_coverage = True
            (logs / "arm-timeout").write_bytes(b"sending signal TERM\n")
            (logs / "qemu_strace.log").write_bytes(b"")
            expired = observe(context, rebuilt, 124)
            self.assertFalse(expired["matched"])
            self.assertTrue(expired["timed_out"])
            self.assertEqual(expired["coverage"]["reason"], "timeout")
            self.assertNotIn("coverage_sets_sha256", expired)


class CoverageContextTests(unittest.TestCase):
    def setUp(self):
        self.case = {"id": "one", "argv": ["-dc", "in.bz2"], "files": {"in.bz2": "YQ==", "x": "Yg=="}}
        self.result = {"qemu_sha256": "1" * 64, "rebuilt_sha256": "2" * 64, "stdin_sha256": "3" * 64,
                       "coverage": {"scope": arm_coverage.FILE_SCOPE, "input_file": "/in.bz2"}}

    def launch(self, binary="/bin/sample.elf", argv0="bzip2", **case):
        return arm_cold._coverage_context(binary, argv0, {**self.case, **case}, self.result)

    def test_guest_context_ignores_host_and_case_label(self):
        before = self.launch()
        with patch.dict("os.environ", {"HOME": "/long/host/home", "TF_REPRO_HOST_PAD": "x"*64}):
            after = self.launch(id="two", files={"x": "Yg==", "in.bz2": "YQ=="})
        self.assertEqual(before, after)
        self.assertEqual(before["argv_bytes"], [5, 3, 6])
        self.assertEqual(before["environment"], ["PATH=/usr/bin:/bin", "HOME=/", "LANG=C", "LC_ALL=C"])
        self.assertEqual(self.launch(argv=["é"])["argv_bytes"], [5, 2])
        self.assertNotIn("private-argument", json.dumps(self.launch(argv=["private-argument"])))

    def test_context_binds_path_argv_and_environment_order(self):
        before = self.launch()["sha256"]
        for change in ({"binary": "/opt/sample.elf"}, {"argv0": "/bzip2"}, {"argv": ["-dc", "xx.bz2"]},
                       {"argv": ["-d", "cin.bz2"]}, {"files": {"in.bz2": "Yw==", "x": "Yg=="}}):
            with self.subTest(change=change):
                self.assertNotEqual(self.launch(**change)["sha256"], before)
        with patch.object(arm_cold, "GUEST_ENV", tuple(reversed(arm_cold.GUEST_ENV))):
            self.assertNotEqual(self.launch()["sha256"], before)

    def test_context_binds_binary_content_emulator_stdin_and_window(self):
        before = self.launch()["sha256"]
        for key in ("qemu_sha256", "rebuilt_sha256", "stdin_sha256"):
            with patch.dict(self.result, {key: "9" * 64}):
                self.assertNotEqual(self.launch()["sha256"], before)
        self.result["coverage"]["input_file"] = "/x"
        self.assertNotEqual(self.launch()["sha256"], before)
        self.result["coverage"] = {"scope": arm_coverage.SCOPE}
        self.assertNotEqual(self.launch()["sha256"], before)
