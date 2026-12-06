import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from taintforge_env import fork_observation as obs
from unpacker import unpack


PROJECT = Path(__file__).resolve().parents[1]
REQUEST = b"PING\n"
RESPONSE = b"PONG\n"


def make_case(data=REQUEST):
    return {"stdin_base64": base64.b64encode(data).decode(),
            "expected_stdout_base64": base64.b64encode(RESPONSE).decode()}


def load(path):
    return json.loads(path.read_text())


def native_stderr(data):
    encoded = "".join(f"\\x{byte:02x}" for byte in data)
    return f'write(2<pipe:[4072]>, "{encoded}", {len(data)}) = {len(data)}\n'.encode()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = Path(temp.name)
        self.logs = self.run / "logs"
        self.cfg = self.run / "config"
        (self.cfg / "analyzer_runtime").mkdir(parents=True)
        (self.logs / "phase1/child").mkdir(parents=True)
        self.case = make_case()
        obs.prepare_stdio(self.run, self.case)
        self.binding = dict(session_id="session", attempt_id="attempt", analysis_instance_id="analysis",
                            attempt_contract_sha256="b" * 64, bundle_sha256="a" * 64)
        self.context = SimpleNamespace(run_dir=self.run, session=SimpleNamespace(session_id="session"),
            attempt_contract=SimpleNamespace(attempt_id="attempt", contract_sha256="b" * 64),
            execution_plan=SimpleNamespace(analyzer_bundle_sha256="a" * 64, target=SimpleNamespace(sha256="e" * 64)))
        (self.cfg / "phase1_binding.json").write_text(json.dumps(self.binding))
        (self.cfg / "analyzer_runtime/bundle.json").write_text(json.dumps({"build_id": "f" * 64, "bundle_sha256": "a" * 64}))
        (self.logs / "fork/namespace").write_text("pid:[23456]\n")
        self.stdout = self.logs / "runtime_stdout.log"
        self.stdout.write_bytes(RESPONSE)
        (self.logs / "qemu_strace.log").write_bytes(b"12 read(0,0x14100,5) = 5\n12 write(1,0x14000,5) = 5\n")
        self.fork = dict(parent_pid=11, child_pid=12, syscall_nr=2, clone_flags=0, fork_trace_seq=8)
        self.events("parent")
        self.events("child")
        self.parent = self.logs / "fork/native.11"
        self.child = self.logs / "fork/native.12"
        self.parent.write_text("+++ exited with 0 +++\n")
        calls = []
        for op, fd, path, data in (("read", 0, self.cfg / "fork.stdin", REQUEST), ("write", 1, self.stdout, RESPONSE)):
            encoded = "".join(f"\\x{n:02x}" for n in data)
            calls.append(f'{op}({fd}<{path}>, "{encoded}", 5) = 5\n')
        self.read_call, self.write_call = [line.encode() for line in calls]
        self.guest_read = b"12 read(0,0x14100,5) = 5\n"
        self.guest_write = b"12 write(1,0x14000,5) = 5\n"
        self.terminal = b"+++ exited with 0 +++\n"
        self.child.write_bytes(self.read_call + self.write_call
                               + native_stderr(self.guest_read + self.guest_write) + self.terminal)

    def events(self, role, *, child_finished=True, identity=None):
        child = role == "child"
        instance = "analysis-child" if child else "analysis"
        file = self.logs / ("phase1/child/events.jsonl" if child else "phase1/events.jsonl")
        event_list = [("analysis_started", {"profile": "linux-i386-one-fork-v1", "build_id": "f" * 64}),
                      ("process_fork_child" if child else "process_fork", self.fork)]
        if not child or child_finished:
            event_list += [("process_exit_requested", {"pid": 12 if child else 11, "status": 0}),
                           ("analysis_finished", {})]
        with file.open("w") as stream:
            for i, (name, data) in enumerate(event_list, 1):
                event = dict(self.binding, schema_version=1, session_id=identity or "session",
                             analysis_instance_id=instance, trace_seq=8 if i == 2 else 8 + i,
                             event_seq=i, event_id=f"{instance}:{i}", event_type=name, data=data)
                print(json.dumps(event), file=stream)

    def verify(self, code=0):
        return obs.collect(self.context, self.case, code)

    def test_child_response_binds_input_executable_and_attempt(self):
        report = self.verify()
        self.assertEqual(report["status"], "complete", report)
        self.assertTrue(report["goal_reached"])
        self.assertEqual((report["input_reader"], report["response_writer"]), ("child", "child"))
        self.assertEqual(report["processes"]["child"]["parent_pid"], report["processes"]["parent"]["pid"])
        self.assertEqual(report["input_sha256"], hashlib.sha256(REQUEST).hexdigest())
        self.assertEqual(report["attempt_contract_sha256"], self.binding["attempt_contract_sha256"])

    def test_parent_success_and_shared_output_do_not_replace_child_terminal(self):
        self.child.write_bytes(self.child.read_bytes().split(b"+++")[0])
        report = self.verify()
        self.assertEqual(report["status"], "incomplete", report)
        self.assertIs(report["processes"]["parent"]["terminal_observed"], True)
        self.assertIs(report["processes"]["child"]["terminal_observed"], False)
        self.assertIs(report["goal_reached"], False)

    def test_missing_parent_terminal_preserves_independent_child_evidence(self):
        self.parent.write_bytes(b"")
        result = self.verify()
        self.assertEqual(result["status"], "incomplete", result)
        self.assertFalse(result["processes"]["parent"]["terminal_observed"])
        self.assertEqual(result["processes"]["child"]["exit_code"], 0)
        self.assertEqual(result["response_writer"], "child")
        self.assertFalse(result["goal_reached"])

    def test_exit_number_needs_guest_corroboration(self):
        self.child.write_bytes(self.child.read_bytes().replace(b"exited with 0", b"exited with 7"))
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_parent_writes_the_same_bytes(self):
        # The two QEMU processes can interleave fragments on their shared stderr pipe.
        (self.logs / "qemu_strace.log").write_bytes(b"11 write(112 read(0,0x14100,5) = 5\n,0x14000,5) = 5\n")
        parent_write = self.guest_write.replace(b"12 write", b"11 write")
        self.child.write_bytes(self.read_call + native_stderr(self.guest_read) + self.terminal)
        self.parent.write_bytes(native_stderr(parent_write[:8]) + self.write_call
                                + native_stderr(parent_write[8:]) + self.terminal)
        result = self.verify()
        self.assertEqual((result["status"], result["response_writer"]), ("complete", "parent"))
        self.assertFalse(result["goal_reached"])

    def test_foreign_and_redirected_observations(self):
        self.events("child", identity="stale")
        self.assertEqual(self.verify()["status"], "incomplete")
        self.events("child")
        self.child.write_bytes(self.child.read_bytes().replace(b"/fork.stdin", b"/elsewhere!"))
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_response_must_follow_consumption_of_the_input(self):
        self.child.write_bytes(self.write_call + self.read_call
                               + native_stderr(self.guest_write + self.guest_read) + self.terminal)
        r = self.verify()
        self.assertEqual((r["status"], r["response_writer"]), ("complete", "child"))
        self.assertFalse(r["goal_reached"])

    def test_foreign_bundle_or_conflicting_fork_cannot_satisfy_the_goal(self):
        self.fork["child_pid"] = 15
        self.events("child")
        self.assertEqual(self.verify()["status"], "incomplete")
        self.fork["child_pid"] = 12
        self.events("child")
        self.context.execution_plan.analyzer_bundle_sha256 = "c" * 64
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_guest_calls_and_kernel_bytes_must_agree(self):
        self.child.write_bytes(self.read_call + self.write_call + native_stderr(self.guest_read) + self.terminal)
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_tracer_deadline_cannot_prove_guest_signal(self):
        self.events("child", child_finished=False)
        self.child.write_text("+++ killed by SIGTERM +++\n")
        self.stdout.write_bytes(b"")
        (self.logs / "qemu_strace.log").write_bytes(b"")
        self.assertEqual(self.verify(124)["status"], "incomplete")

    def test_case_rejects_empty_oversize_malformed_and_linked_data(self):
        path = self.run / "case.json"
        for value in ("", "!", base64.b64encode(bytes(obs.LIMIT + 1)).decode()):
            path.write_text(json.dumps(dict(self.case, stdin_base64=value)))
            with self.assertRaises(ValueError):
                obs.read_case(path)
        path.write_text(json.dumps(self.case))
        self.assertEqual(obs.read_case(path), self.case)
        linked = self.run / "linked"
        linked.symlink_to(path)
        with self.assertRaises(OSError):
            obs.read_case(linked)


@unittest.skipUnless(os.environ.get("TF_TEST_PHASE2_FORK") == "1", "requires the Linux sudo / QEMU-i386 adapter")
class UnifiedForkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.qemu = os.environ.get("TF_QEMU_I386") or os.environ.get("TF_WARM_QEMU") or shutil.which("qemu-i386")
        plugin = os.environ.get("TF_PHASE1_PLUGIN")
        sdk = os.environ.get("TF_QEMU_INCLUDE")
        if not cls.qemu or not (plugin or sdk):
            raise RuntimeError("configure TF_QEMU_I386 and TF_QEMU_INCLUDE or TF_PHASE1_PLUGIN")
        cls.plugin = Path(plugin) if plugin else unpack.build_plugin(sdk, cls.work / "plugin")
        for name, options in (("child-writes", []), ("parent-writes", ["--defsym", "PARENT_OUTPUT=1"])):
            obj = cls.work / (name + ".o")
            subprocess.run(["as", "--32", *options, "-o", obj, PROJECT / "tests/phase2_fork_stdio.S"], check=True)
            subprocess.run(["ld", "-m", "elf_i386", "-static", "-o", cls.work / name, obj], check=True)

    def attempt(self, executable, data, *, timeout=60, drop_child_terminal=False):
        with tempfile.TemporaryDirectory(dir=self.work) as temporary:
            return self.run_case(Path(temporary), executable, data, timeout, drop_child_terminal)

    def run_case(self, root, executable, data, timeout, drop_child_terminal):
        from scripts import run_unified_pipeline as unified
        from taintforge_env.prebuilt_runner import PrebuiltRootfsRunner

        case = root / "case.json"
        case.write_text(json.dumps(make_case(data)))
        out = root / "out"
        args = ["run", "--binary", str(self.work / executable), "--qemu", str(self.qemu),
                "--plugin", str(self.plugin), "--fork-case", str(case), "--out", str(out), "--network", "none",
                "--max-iterations", "1", "--max-steps", "1", "--timeout", str(timeout)]
        if drop_child_terminal:
            class LostChildStatus(PrebuiltRootfsRunner):
                def _save_execution(self, context, guest_exit_code):
                    logs = context.run_dir / "logs"
                    events = (json.loads(line) for line in (logs / "phase1/child/events.jsonl").read_text().splitlines())
                    fork = next(e["data"] for e in events if e["event_type"] == "process_fork_child")
                    path = logs / f"fork/native.{fork['child_pid']}"
                    lines = path.read_bytes().splitlines(keepends=True)
                    if lines[-1] != b"+++ exited with 0 +++\n":
                        raise RuntimeError("expected an actual child exit before removing its terminal record")
                    path.write_bytes(b"".join(lines[:-1]))
                    return super()._save_execution(context, guest_exit_code)

            launch = unified.prepare(unified.parser().parse_args(args))
            _, status = unified.run_session(out, launch, max_steps=1, runner_factory=LostChildStatus)
            self.assertEqual(status, 1)
        else:
            proc = subprocess.run([sys.executable, "-B", "-m", "scripts.run_unified_pipeline", *args],
                                  cwd=PROJECT, capture_output=True, text=True, timeout=360)
            self.assertTrue((out / "unified_report.json").is_file(), proc.stdout[-2000:] + proc.stderr[-2000:])
        report = load(out / "unified_report.json")
        self.assertIn("process_family", report.get("execution", {}), report)
        family = report["execution"]["process_family"]
        self.assertEqual(family["session_id"], report["session_id"])
        self.assertEqual(family["attempt_contract_sha256"], report["finalization"]["attempt_contract_sha256"])
        self.assertEqual(family["input_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(family["target_sha256"], hashlib.sha256((self.work / executable).read_bytes()).hexdigest())
        # Look from the host PID namespace. Processes that exited during enumeration may disappear.
        check = """import os, sys
from pathlib import Path
for entry in Path('/proc').glob('[0-9]*/ns/pid'):
    try:
        if os.readlink(entry) == sys.argv[1]:
            sys.exit('surviving process in the attempt namespace: ' + str(entry))
    except FileNotFoundError:
        pass
"""
        subprocess.run(["sudo", sys.executable, "-c", check, family["pid_namespace"]], check=True)
        return report, family

    def test_root_first_response_and_signal_twice(self):
        for data in (REQUEST, b"TERM\n"):
            sessions = set()
            for run in range(2):
                with self.subTest(data=data, run=run):
                    report, family = self.attempt("child-writes", data)
                    self.assertNotIn(family["session_id"], sessions)
                    sessions.add(family["session_id"])
                    rows = family["processes"]
                    self.assertEqual(rows["parent"]["returncode"], 0, family)
                    self.assertEqual(rows["child"]["parent_pid"], rows["parent"]["pid"])
                    self.assertIs(family["goal_reached"], data == REQUEST, family)
                    self.assertEqual(family["status"], "complete", family)
                    self.assertIs(rows["child"]["terminal_observed"], True)
                    self.assertEqual(family["input_reader"], "child")
                    if data == REQUEST:
                        self.assertEqual(family["response_writer"], "child")
                        self.assertEqual(rows["child"]["returncode"], 0)
                        self.assertEqual(report["stop_reason"], "goal_reached")
                    else:
                        self.assertEqual(rows["child"]["signal"], int(signal.SIGTERM))
                        self.assertIsNone(family["response_writer"])

    def test_lost_child_terminal_with_successful_wrapper_twice(self):
        for run in range(2):
            with self.subTest(run=run):
                report, family = self.attempt("child-writes", REQUEST, drop_child_terminal=True)
                self.assertEqual(report["execution"]["guest_exit_code"], 0)
                self.assertEqual(report["outcome"], "intervention_required", report)
                self.assertEqual(family["status"], "incomplete", family)
                self.assertEqual(family["processes"]["parent"]["exit_code"], 0)
                self.assertIs(family["processes"]["child"]["terminal_observed"], False)
                self.assertEqual((family["input_reader"], family["response_writer"]), ("child", "child"))
                self.assertIn("missing child kernel terminal", family["reason"])
                self.assertFalse(family["goal_reached"])

    def test_deadline_reaps_the_child(self):
        report, family = self.attempt("child-writes", b"HOLD\n", timeout=12)
        self.assertTrue(report["execution"]["timed_out"])
        self.assertEqual(family["status"], "incomplete", family)
        self.assertIs(family["processes"]["child"]["terminal_observed"], False)
        self.assertFalse(family["goal_reached"])

    def test_parent_output_is_attributed_to_parent(self):
        _, family = self.attempt("parent-writes", REQUEST, timeout=60)
        self.assertEqual((family["status"], family["input_reader"], family["response_writer"]),
                         ("complete", "child", "parent"), family)
        self.assertFalse(family["goal_reached"])
