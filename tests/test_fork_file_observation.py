"""Role-bound file evidence, including independent process outcomes."""

import hashlib
import json
import unittest

from taintforge_env import fork_observation as obs
from tests import test_fork_observation as stdio


def escaped(data):
    return b"".join(b"\\x%02x" % byte for byte in data)


class FileEvidenceTests(unittest.TestCase):
    def setUp(self):
        fixture = stdio.EvidenceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.f = fixture
        self.spec = {"path": "/etc/device.conf", "sha256": hashlib.sha256(b"blue").hexdigest()}
        fixture.case["required_file"] = self.spec
        fixture.context.execution_rootfs = fixture.run / "attempt-rootfs"
        self.path = self.spec["path"].encode()
        self.host = str(fixture.context.execution_rootfs / "etc/device.conf").encode()
        self.prefix = b'openat(AT_FDCWD, "' + escaped(self.path) + b'", O_RDONLY)'
        self.native_open = self.prefix + b' = 5<' + self.host + b'>\n'
        self.native_missing = self.prefix + b' = -1 ENOENT (No such file or directory)\n'
        self.guest_prefix = b'12 openat(AT_FDCWD,"/etc/device.conf",O_RDONLY)'
        self.guest_open = self.guest_prefix + b' = 5\n'
        self.guest_missing = self.guest_prefix + b' = -1 errno=2 (No such file or directory)\n'
        self.native_reads = b"".join(self.read(block, size) for block, size in ((b"bl", 2), (b"ue", 2), (b"", 1)))
        self.native_close = b"close(5<" + self.host + b">) = 0\n"
        self.guest_reads = b"12 read(5,0xa0,2) = 2\n12 read(5,0xa2,2) = 2\n12 read(5,0xa4,1) = 0\n"
        self.guest_close = b"12 close(5) = 0\n"
        self.native = self.native_open + self.native_reads + self.native_close
        self.guest = self.guest_open + self.guest_reads + self.guest_close

    def read(self, data, requested):
        return b'read(5<' + self.host + b'>, "' + escaped(data) + b'", %d) = %d\n' % (requested, len(data))

    def observe(self, native, guest, *, before=True, terminal=True):
        f = self.f
        raw = f.read_call + (native + f.write_call if before else f.write_call + native)
        qemu = f.guest_read + (guest + f.guest_write if before else f.guest_write + guest)
        f.child.write_bytes(raw + stdio.native_stderr(qemu) + (f.terminal if terminal else b""))
        return f.verify()

    def test_input_must_precede_file_open_in_both_traces(self):
        for native, guest, status in ((self.native, self.guest, "read"),
                                      (self.native_missing, self.guest_missing, "missing")):
            with self.subTest(status=status):
                f = self.f
                f.child.write_bytes(native + f.read_call + f.write_call +
                                    stdio.native_stderr(guest + f.guest_read + f.guest_write) + f.terminal)
                result = f.verify()
                self.assertEqual(result["status"], "complete", result)
                self.assertEqual(result["file_observation"]["status"], status)
                self.assertFalse(result["file_observation"]["after_input"])
                self.assertFalse(result["goal_reached"])
                f.child.write_bytes(native + f.read_call + f.write_call +
                                    stdio.native_stderr(f.guest_read + guest + f.guest_write) + f.terminal)
                self.assertEqual(f.verify()["status"], "incomplete")

    def test_zero_size_request_and_truncated_prefix_do_not_prove_eof(self):
        for native, guest in ((self.read(b"", 0), b"12 read(5,0xa0,0) = 0\n"),
                              (self.read(b"blue", 4), b"12 read(5,0xa0,4) = 4\n")):
            with self.subTest(native=native):
                result = self.observe(self.native_open + native + self.native_close,
                                      self.guest_open + guest + self.guest_close)
                self.assertEqual(result["file_observation"]["status"], "unobserved")
                self.assertFalse(result["goal_reached"])
        result = self.observe(self.native_open + self.native_reads + self.read(b"x", 1) + self.native_close,
                              self.guest_open + self.guest_reads + b"12 read(5,0xa7,1) = 1\n" + self.guest_close)
        self.assertEqual(result["status"], "incomplete")

    def test_partial_reads_and_eof_hash_transferred_bytes(self):
        result = self.observe(self.native, self.guest)
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["goal_reached"])
        self.assertEqual(result["file_observation"], dict(path="/etc/device.conf",
            expected_sha256=self.spec["sha256"], role="child", pid=12, status="read",
            bytes=4, sha256=self.spec["sha256"], after_input=True))
        self.assertEqual(result["processes"]["child"]["exit_code"], 0)

    def test_wrong_bytes_with_confirmed_eof_are_reported_under_the_child_pid(self):
        actual = self.native.replace(escaped(b"ue"), escaped(b"ah"))
        result = self.observe(actual, self.guest)
        self.assertEqual(result["status"], "complete", result)
        self.assertFalse(result["goal_reached"])
        self.assertEqual(result["file_observation"]["status"], "read")
        self.assertEqual(result["file_observation"]["sha256"], hashlib.sha256(b"blah").hexdigest())
        self.assertEqual(result["file_observation"]["expected_sha256"], self.spec["sha256"])

    def test_digest_independent_of_bytes_expected_by_case(self):
        for data in (b"bend", b"b"):
            with self.subTest(data=data):
                native = self.native_open + self.read(data, 4)
                guest = self.guest_open + b"12 read(5,0xa0,4) = %d\n" % len(data)
                result = self.observe(native, guest)
                self.assertEqual(result["status"], "complete", result)
                self.assertFalse(result["goal_reached"])
                self.assertEqual(result["file_observation"]["status"], "unobserved")
                self.assertEqual(result["file_observation"]["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(result["file_observation"]["pid"], 12)

    def test_read_only_missing_requires_both_observers_and_same_pid(self):
        result = self.observe(self.native_missing, self.guest_missing)
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(result["file_observation"]["status"], "missing")
        self.assertIsNone(result["file_observation"]["sha256"])
        self.assertFalse(result["goal_reached"])
        for native, guest in (
            (self.native_missing, self.guest_missing.replace(b"12 open", b"11 open")),
            (self.native_missing.replace(b"RDONLY", b"WRONLY"), self.guest_missing),
            (self.native_missing, self.guest_missing.replace(b"RDONLY", b"WRONLY")),
            (self.native_missing.replace(b"ENOENT", b"EACCES"), self.guest_missing),
            (b"", self.guest_missing), (self.native_missing, b"")
        ):
            with self.subTest(native=native, guest=guest):
                result = self.observe(native, guest)
                self.assertEqual(result["status"], "incomplete", result)
                self.assertEqual(result["file_observation"]["status"], "unobserved")
                self.assertTrue(result["processes"]["child"]["terminal_observed"])
                self.assertFalse(result["goal_reached"])

    def test_other_path_fd_reopen_or_inconsistent_count_is_rejected(self):
        for native, guest in (
            (self.native.replace(self.host, b"/somewhere/else"), self.guest),
            (self.native.replace(b"read(5<", b"read(9<"), self.guest),
            (self.native.replace(b', 2) = 2', b', 2) = 1'), self.guest),
            (self.native.replace(self.native_open, b""), self.guest.replace(self.guest_open, b"")),
            (self.native + self.native, self.guest + self.guest),
            (self.native, self.guest.replace(b"read(5", b"read(7")),
            (self.native, self.guest.replace(self.guest_reads, b"12 write(5,0xa0,2) = 2\n" + self.guest_reads)),
            (self.native.replace(self.native_close, b"lseek(5<" + self.host + b">, 3, SEEK_SET) = 3\n"
                                 + self.native_close), self.guest),
        ):
            with self.subTest(native=native, guest=guest):
                result = self.observe(native, guest)
                self.assertEqual(result["status"], "incomplete", result)
                self.assertFalse(result["goal_reached"])

    def test_escalated_wrapper_termination_suppresses_missing_file_repair(self):
        f = self.f
        path = f.logs / "phase1/events.jsonl"
        events = [json.loads(line) for line in path.read_bytes().splitlines()]
        path.write_text("".join(json.dumps(e) + "\n" for e in events
                                if e["event_type"] not in ("process_exit_requested", "analysis_finished")))
        f.parent.write_bytes(b"+++ killed by SIGKILL +++\n")
        self.observe(self.native_missing, self.guest_missing)
        result = f.verify(137)
        self.assertEqual(result["status"], "incomplete", result)
        self.assertEqual(result["file_observation"]["status"], "missing")
        self.assertEqual(result["processes"]["parent"]["signal"], 9)
        self.assertFalse(result["goal_reached"])

    def test_missing_terminal_retains_independent_read_evidence(self):
        result = self.observe(self.native, self.guest, terminal=False)
        self.assertEqual(result["status"], "incomplete")
        self.assertFalse(result["goal_reached"])
        self.assertEqual(result["file_observation"]["sha256"], self.spec["sha256"])
        self.assertFalse(result["processes"]["child"]["terminal_observed"])
        self.assertTrue(result["processes"]["parent"]["terminal_observed"])

    def test_file_read_must_precede_response_and_belong_to_child(self):
        result = self.observe(self.native, self.guest, before=False)
        self.assertEqual(result["status"], "complete", result)
        self.assertFalse(result["goal_reached"])
        self.f.parent.write_bytes(self.native + stdio.native_stderr(self.guest.replace(b"12 ", b"11 "))
                                  + self.f.terminal)
        result = self.observe(b"", b"")
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(result["file_observation"]["role"], "parent")
        self.assertFalse(result["goal_reached"])
        result = self.observe(self.native, self.guest)
        self.assertEqual(result["status"], "incomplete", result)

    def test_invalid_spec_and_default_trace_filter(self):
        path = self.f.run / "case.json"
        for spec in (None, {}, dict(self.spec, path="/sys/class/name"), dict(self.spec, path="/etc/../x"),
                     dict(self.spec, sha256="ab"), dict(self.spec, spare=True)):
            with self.subTest(spec=spec):
                path.write_text(json.dumps(dict(self.f.case, required_file=spec)))
                with self.assertRaises(ValueError):
                    obs.read_case(path)
        path.write_text(json.dumps(dict(self.f.case, stdin_base64="Zh==")))
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            obs.read_case(path)
        path.write_text(json.dumps(self.f.case))
        self.assertEqual(obs.read_case(path)["required_file"], self.spec)
        default, _ = obs.tracing_command(self.f.run)
        selected, _ = obs.tracing_command(self.f.run, self.spec, self.f.context.execution_rootfs)
        self.assertNotIn("-P", default)
        self.assertIn("-P /etc/device.conf -P " + self.host.decode(), selected)
        self.assertIn("trace-fds=0,1,2", selected)

    def test_read_budget_is_cumulative(self):
        native = self.native_open + self.read(b"x" * 4096, 4096) + self.read(b"x", 1) + self.native_close
        guest = self.guest_open + b"12 read(5,0xb0,4096) = 4096\n12 read(5,0xc0,1) = 1\n" + self.guest_close
        result = self.observe(native, guest)
        self.assertEqual(result["status"], "incomplete", result)
        self.assertFalse(result["goal_reached"])
