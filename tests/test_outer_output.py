import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from experiments.outer_vm.linux import fork_evidence, lifecycle, output
from experiments.outer_vm.linux.fork_case import PROFILES
from scripts import check_outer_linux as vm


class LogTests(unittest.TestCase):
    def run_writer(self, console, errors, wait=False, *, overflow=None):
        # A real child writes both sockets through the normal controller.
        program = """
import os, sys, time
serial = int(sys.argv[-1].split('fd=')[-1])
os.write(serial, b'c' * int(sys.argv[1]))
os.write(2, b'e' * int(sys.argv[2]))
print('{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}', flush=True)
if sys.argv[3] == 'True':
    time.sleep(20)
"""
        def drive(monitor, pidfd):
            return "finish" if vm.readable(pidfd, 5) else "deadline"

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            row = {"case": "first", "qemu_reaped": False}
            args = [sys.executable, "-c", program, str(console), str(errors), str(wait)]
            with patch.dict(output.LOG_LIMITS, {"console.log": 512, "qemu.stderr": 512}):
                if overflow:
                    with self.assertRaises(output.OutputLimit) as caught:
                        lifecycle.run_owned(row, dest, args, drive, 5, serial=True)
                    self.assertEqual(row["output_limit"], caught.exception.details)
                    if isinstance(overflow, str):
                        self.assertEqual(row["output_limit"]["source"], overflow)
                    self.assertEqual(row["output_limit"]["stage"], "boot")
                else:
                    lifecycle.run_owned(row, dest, args, drive, 5, serial=True)
            self.assertTrue(row["qemu_reaped"])
            for role in ("controller_pid", "qemu_pid"):
                with self.assertRaises(ProcessLookupError):
                    os.kill(row[role], 0)
            for name in ("console.log", "qemu.stderr"):
                self.assertEqual((dest / name).stat().st_size, row["output_bytes"][name])
                self.assertLessEqual(row["output_bytes"][name], 512)
            return row

    def test_exact_limits_then_eof(self):
        row = self.run_writer(512, 512)
        self.assertEqual(row["output_bytes"], {"console.log": 512, "qemu.stderr": 512})
        self.assertEqual(row["qemu_returncode"], 0)

    def test_native_log_worker_is_gone_before_the_next_fork(self):
        wait = lifecycle.wait_for_log_thread
        with patch.object(lifecycle, "wait_for_log_thread", wraps=wait) as joined:
            self.run_writer(1, 1)
            self.run_writer(513, 0, wait=True, overflow="console.log")
        self.assertEqual(joined.call_count, 2)
        for call in joined.call_args_list:
            self.assertFalse(Path(f"/proc/self/task/{call.args[0]}").exists())
        with patch.object(lifecycle.time, "monotonic", side_effect=[0, 3]), self.assertRaises(TimeoutError):
            wait(os.getpid())

    def test_live_overflow_stops_writer_and_reaps_both_processes(self):
        for name, sizes in (("console.log", (513, 0)), ("qemu.stderr", (0, 513))):
            with self.subTest(name=name):
                row = self.run_writer(*sizes, wait=True, overflow=name)
                self.assertEqual(row["qemu_returncode"], -signal.SIGKILL)
                self.assertEqual(row["output_limit"]["observed_bytes"], 513)
                self.assertEqual(row["output_bytes"][name], 512)

    def test_final_excess_byte_still_rejects_poweroff(self):
        self.run_writer(513, 0, overflow="console.log")

    def test_shared_budget_across_live_streams(self):
        with patch.object(output, "CASE_BYTES", 800):
            row = self.run_writer(400, 401, wait=True, overflow=True)
        self.assertEqual(sum(row["output_bytes"].values()), 800)
        self.assertEqual(row["output_limit"]["scope"], "case")

    def test_short_log_write_fails(self):
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as src, os.fdopen(writer, "wb", buffering=0) as sink:
            sink.write(b"1234")
            with self.assertRaisesRegex(OSError, "short write"):
                output.drain_streams([(src, "console.log", 4, lambda chunk: len(chunk) - 1)], {})


class ExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dest = Path(self.temp.name)
        self.disk = self.dest / "base.raw"
        self.disk.write_bytes(b"clean")
        self.row = {"case": "first", "nonce": "new"}
        self.children = []

    def debugfs(self, program):
        popen = subprocess.Popen

        def launch(argv, **kwargs):
            if argv[0] != "debugfs":
                return popen(argv, **kwargs)
            self.assertEqual(argv[1], "-R")
            child = popen([sys.executable, "-B", "-c", "import os, sys, time\n" + program, argv[2]], **kwargs)
            self.children.append(child)
            return child
        return patch.object(output.subprocess, "Popen", launch)

    def tearDown(self):
        for child in self.children:
            self.assertIsNotNone(child.returncode)
            self.assertTrue(child.stdout.closed and child.stderr.closed)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)

    def test_tcp_exactly_eight_bytes_or_reject_even_valid_prefix(self):
        with self.debugfs("os.write(1, b'NET6_OK\\n')"):
            self.assertEqual(output.extract(self.disk, output.TCP_STDOUT, self.row), vm.STDOUT)
        row = {}
        with self.debugfs("os.write(1, b'NET6_OK\\n!'); time.sleep(20)"), self.assertRaises(output.OutputLimit):
            output.extract(self.disk, output.TCP_STDOUT, row)
        self.assertEqual(row["output_bytes"][output.TCP_STDOUT], 8)
        self.assertEqual(row["output_limit"]["observed_bytes"], 9)
        self.assertEqual(row["output_limit"]["reader_returncode"], -signal.SIGKILL)

    def test_only_known_artifacts_can_start_a_reader(self):
        with patch.object(output.subprocess, "Popen") as popen, self.assertRaises(KeyError):
            output.extract(self.disk, "/other", self.row)
        popen.assert_not_called()

    def test_hash_streams_multiple_blocks_and_rejects_excess(self):
        path = "/n/net/tcp/input/client.elf"
        limit = output.HASH_LIMITS[path]
        with self.debugfs(f"os.write(1, b'a' * {limit})"):
            digest = output.extract(self.disk, path, self.row)
        self.assertEqual(digest, hashlib.sha256(b"a" * limit).hexdigest())
        with self.debugfs(f"os.write(1, b'a' * {limit + 1})"), self.assertRaises(output.OutputLimit):
            output.extract(self.disk, path, {})

    def test_error_stream_can_fill_before_stdout(self):
        limit = output.LOG_LIMITS["debugfs.stderr"]
        with self.debugfs(f"os.write(2, b'e' * {limit + 1}); time.sleep(20)"), self.assertRaises(output.OutputLimit):
            output.extract(self.disk, "/tf-fault.json", self.row)
        self.assertEqual(self.row["output_limit"]["source"], "debugfs.stderr")
        self.assertEqual(self.row["output_limit"]["guest_path"], "/tf-fault.json")
        self.assertEqual(self.row["output_bytes"]["debugfs.stderr"], limit)

    def test_diagnostics_are_cumulative_across_readers(self):
        banner = b"debugfs 1.47.2\n"
        with patch.dict(output.LOG_LIMITS, {"debugfs.stderr": 2 * len(banner) - 1}), \
                self.debugfs(f"os.write(2, {banner!r}); os.write(1, b'{{}}')"):
            self.assertEqual(output.extract(self.disk, "/tf-result.json", self.row), b"{}")
            with self.assertRaises(output.OutputLimit):
                output.extract(self.disk, "/tf-fault.json", self.row)
        self.assertEqual(self.row["output_limit"]["observed_bytes"], 2 * len(banner))

    def test_previous_reads_and_console_count_against_same_budget(self):
        self.row["output_bytes"] = {"console.log": 6}
        with patch.object(output, "CASE_BYTES", 10), self.debugfs("os.write(1, b'{}')"):
            output.extract(self.disk, "/tf-result.json", self.row)
            output.extract(self.disk, "/tf-fault.json", self.row)
            with self.assertRaises(output.OutputLimit):
                output.extract(self.disk, "/n/p/acceptance.json", self.row)
        self.assertEqual(self.row["output_limit"]["scope"], "case")
        self.assertEqual(sum(self.row["output_bytes"].values()), 10)

    def test_timeout_even_after_streams_close(self):
        with patch.object(output, "EXTRACT_SECONDS", .4):
            for prog in ("time.sleep(20)", "os.close(1); os.close(2); time.sleep(20)"):
                with self.subTest(prog=prog), self.debugfs(prog), self.assertRaises(TimeoutError):
                    output.extract(self.disk, "/tf-fault.json", self.row)
                self.assertEqual(self.children[-1].returncode, -signal.SIGKILL)

    def test_empty_failed_and_invalid_reads_never_publish_json(self):
        path = self.dest / "guest.json"
        for prog in ("pass", "os.write(1, b'{}'); sys.exit(1)", "os.write(1, b'{')", "os.write(1, b'[]')",
                     "os.write(1, b'{}'); os.write(2, b'debugfs 1.47.2\\ncat: short read\\n')"):
            with self.subTest(prog=prog), self.debugfs(prog), self.assertRaises(ValueError):
                vm.read_record(self.row, self.disk, "/tf-result.json", path)
            self.assertFalse(path.exists())

    def test_oversized_valid_json_is_never_parsed_or_published_and_disk_is_removed(self):
        limit = output.FILE_LIMITS["/tf-result.json"]
        with self.debugfs(f"os.write(1, b'{{}}'.ljust({limit + 1}))"), patch.object(vm, "boot"), \
                patch.object(vm.json, "loads", side_effect=AssertionError("parsed partial input")), \
                self.assertRaises(output.OutputLimit):
            vm.run_case(self.row, self.dest, self.dest, "qemu", "tcg", vm.sha(self.disk))
        self.assertTrue(self.row["private_disk_removed"] and self.row["disk_directory_removed"])
        self.assertEqual(self.row["workload_status"], "failed")
        self.assertFalse((self.dest / "first/guest.json").exists())
        self.assertEqual(self.disk.read_bytes(), b"clean")

    def test_guest_objects_cannot_expand_the_host_journal(self):
        for value in (["nested"], {"version": "text"}, "x" * 257, "x\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                vm.report_text(value)
        for runtime in ({"qemu": ["hash"]}, {str(i): "hash" for i in range(4)}):
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                vm.report_runtime({"runtime_sha256": runtime})
        raw = b'{"ok":' + b"[" * 100 + b"1" + b"]" * 100 + b"}"
        dest = self.dest / "guest.json"
        with self.debugfs(f"os.write(1, {raw!r})"):
            vm.read_record(self.row, self.disk, "/tf-result.json", dest)
        self.assertEqual(dest.read_bytes(), raw)

    def test_missing_expected_fault_cannot_pass(self):
        self.row["case"] = "serial_limit"
        with patch.object(vm, "boot"), patch.object(vm, "collect_case"), self.assertRaisesRegex(ValueError, "not enforced"):
            vm.run_case(self.row, self.dest, self.dest, "qemu", "tcg", vm.sha(self.disk))
        self.assertTrue(self.row["private_disk_removed"] and self.row["disk_directory_removed"])

    def test_fork_stat_and_body_are_both_bounded(self):
        stat = b"Inode: 2 Type: regular Size: 4\n"
        with patch.dict(output.FORK_LIMITS, {"stat": len(stat), "record": 4}):
            for command in ("stat", "cat"):
                row = {}
                program = f"""
op = sys.argv[1].split()[0]
os.write(1, ({stat!r} if op == 'stat' else b'data') + (b'!' if op == {command!r} else b''))
if op == {command!r}:
    time.sleep(20)
"""
                with self.subTest(command=command), self.debugfs(program), self.assertRaises(output.OutputLimit):
                    fork_evidence.save_file(output.DiskReader(self.disk, row), Path("/n"), self.dest, "paused.json")
                details = row["output_limit"]
                self.assertEqual(details["operation"], command)
                self.assertEqual(details["observed_bytes"], details["limit_bytes"] + 1)
                self.assertEqual(details["reader_returncode"], -signal.SIGKILL)
                self.assertFalse((self.dest / "paused.json").exists())

    def test_fork_files_and_stat_share_budget_with_live_logs_and_receipt(self):
        stat = b"Inode: 2 Type: regular Size: 4\n"
        reader = output.DiskReader(self.disk, self.row)
        reader.counts.update({"console.log": 8, "/tf-result.json": 2})
        limit = 10 + 3 * len(stat) + 2 * 4
        program = f"os.write(1, {stat!r} if sys.argv[1].startswith('stat ') else b'data')"
        with patch.object(output, "CASE_BYTES", limit), patch.dict(output.FORK_LIMITS, {"record": 4}), \
                self.debugfs(program):
            self.assertEqual(reader.read("/n/one"), b"data")
            self.assertEqual(reader.read("/n/two", digest=True), hashlib.sha256(b"data").hexdigest())
            with self.assertRaises(output.OutputLimit):
                reader.read("/n/three")
        self.assertEqual(len(self.children), 5)  # No cat for the third inode.
        self.assertEqual(sum(reader.counts.values()), limit)
        self.assertEqual(self.row["output_limit"]["scope"], "case")
        self.assertNotIn("observed_bytes", self.row["output_limit"])

    def test_fork_bad_inode_or_diagnostic_cannot_publish_partial_evidence(self):
        for program in ("os.write(2, b'I/O error')",
                        "os.write(1, b'Inode: 2 Type: regular Size: 4' if sys.argv[1].startswith('stat ') else b'{}')",
                        "os.write(1, b'Inode: 2 Type: regular Size: 2' if sys.argv[1].startswith('stat ') else b'{}'); "
                        "sys.argv[1].startswith('cat ') and os.write(2, b'cat: short read')"):
            with self.subTest(program=program), self.debugfs(program), self.assertRaises(ValueError):
                fork_evidence.save_file(output.DiskReader(self.disk, self.row), Path("/n"), self.dest, "case.json")
            self.assertFalse((self.dest / "case.json").exists())
        reader = output.DiskReader(self.disk, self.row)
        for msg in (b"I/O error", b"/other: File not found by ext2_lookup",
                    b"/missing: File not found by ext2_lookup\nI/O error"):
            with self.debugfs(f"os.write(2, {msg!r})"), self.assertRaises(ValueError):
                reader.read("/missing", missing=True)
        for path in ("/n/../other", "relative", "/n/text\nquit", "/n/a b"):
            with patch.object(output.subprocess, "Popen") as start, self.assertRaises(ValueError):
                reader.read(path)
            start.assert_not_called()

    def test_fault_requires_matching_boot_and_exact_channel(self):
        boot = str(uuid.uuid4())
        case = "artifact_limit"
        console = f"TF-FAULT-READY {case} new {boot}\r\n".encode()
        (self.dest / "console.log").write_bytes(console)
        fault = dict(arch="x86_64", nonce="new", boot_id=boot, job=case, kernel="test",
                     fresh_work_directory=True, interfaces_before=["lo"], shared_mounts_before=[])
        limit = output.FILE_LIMITS["/tf-result.json"]
        self.row.update(case=case, controller_returncode=0, qemu_reaped=True, qemu_returncode=0,
                        shutdown={"guest": True, "reason": "guest-shutdown"},
                        output_bytes={"console.log": len(console), "/tf-result.json": limit},
                        output_limit=dict(stage="extract", scope="stream", source="/tf-result.json",
                                          observed_bytes=limit + 1, limit_bytes=limit, reader_returncode=0))
        with self.debugfs(f"os.write(1, {json.dumps(fault).encode()!r})"):
            vm.verify_limit(self.row, self.dest, self.disk)
            for field, value in (("source", "debugfs.stderr"), ("stage", "boot"), ("scope", "case"),
                                 ("observed_bytes", limit), ("reader_returncode", None)):
                with self.subTest(field=field), patch.dict(self.row["output_limit"], {field: value}), \
                        self.assertRaises(ValueError):
                    vm.verify_limit(self.row, self.dest, self.disk)
            self.row["nonce"] = "old"
            with self.assertRaisesRegex(ValueError, "marker"):
                vm.verify_limit(self.row, self.dest, self.disk)


class ProfileTests(unittest.TestCase):
    def test_profile_jobs_build_options_and_repeat_checks(self):
        pair = ("first", "cold_restart")
        lifecycle_cases = ("guest_timeout", "first", "controller_loss", "cold_restart", "pipeline")
        recovery = lifecycle_cases + ("supervisor_loss", "recovery_tcp")
        limits = recovery + ("serial_limit", "serial_recovery_tcp", "artifact_limit", "artifact_recovery_tcp")
        profiles = {"tcp": pair, "lifecycle": lifecycle_cases, "recovery": recovery, "limits": limits,
                    "fork-file": pair, "rebuilt-fork-file": pair}
        for profile, cases in profiles.items():
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                image = out / "image"
                image.mkdir()
                disk = image / "base.raw"
                disk.write_bytes(b"fixture")
                report = {"runs": []}
                runtime = {"qemu": "test"}
                info = {"runtime_sha256": runtime, "images_sha256": {"base.raw": vm.sha(disk)}}

                def complete(row, *args, **kwargs):
                    name = row["case"]
                    dest = out / name
                    dest.mkdir()
                    logs = {"qemu.stderr": 0, "console.log": 0}
                    for log in logs:
                        (dest / log).touch()
                    row.update(output_bytes=logs, boot_id=name, fixture_sha256="elf", runtime_sha256=runtime,
                               qemu_reaped=True, private_disk_removed=True, disk_directory_removed=True)
                    if profile in PROFILES:
                        self.assertEqual(row["job"], PROFILES[profile][name])
                        if profile == "rebuilt-fork-file":
                            row["positive"] = {"handoff": dict(packed_sha256="p", rebuilt_sha256="r",
                                                                capture_session_id=name)}
                    else:
                        self.assertNotIn("job", row)
                        row["lifecycle_attempt"] = name

                with patch.object(vm.shutil, "which", return_value=sys.executable), \
                        patch.object(vm.subprocess, "check_output", return_value="qemu-test"), \
                        patch.object(vm, "build", return_value=info) as build, \
                        patch.object(vm, "run_case", complete), patch.object(vm, "supervisor_loss", complete), \
                        patch.object(vm, "validate_repeat", wraps=vm.validate_repeat) as repeat, \
                        patch("builtins.print"):
                    vm.check_run(report, out, image, "tcg", None, profile)
                build.assert_called_once_with(image, None, out, pipeline="pipeline" in cases,
                                               fork_file=profile in PROFILES, rebuilt_file=profile == "rebuilt-fork-file")
                self.assertEqual(report["status"], "passed")
                self.assertEqual(tuple(r["case"] for r in report["runs"]), cases)
                self.assertEqual(repeat.call_count, 1 + sum(c.endswith("_tcp") for c in cases))

    def test_fork_and_limit_jobs_use_supervised_serial(self):
        jobs = [(name, job) for profile in PROFILES.values() for name, job in profile.items()]
        for case, job in jobs + [("serial_limit", None), ("artifact_limit", None)]:
            row = dict(case=case, nonce="1" * 32, guest_clock="default")
            if job:
                row["job"] = job
            with self.subTest(row=row), patch.object(vm, "run_owned") as run:
                vm.boot(row, Path("."), Path("disk"), Path("image"), "qemu", "kvm")
                args = run.call_args.args[2]
                self.assertIn("tf_job=" + (job or case), args[args.index("-append") + 1].split())
                self.assertEqual(args[args.index("-serial") + 1], "chardev:console")
                self.assertTrue(run.call_args.kwargs["serial"])
                self.assertEqual(args[args.index("-nic") + 1], "none")
