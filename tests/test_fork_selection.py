"""Automatic child-file selection. The local integration test uses synthetic guest records."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import run_unified_pipeline as cli
from taintforge_env import fork_observation, fork_selection
from taintforge_env.prebuilt_runner import PrebuiltRootfsRunner, SubprocessCommandExecutor
from taintforge_env.observations import ObservationBundle
from taintforge_env.repair_files import CATALOG, SuppliedFile
from taintforge_env.repair_planner import RepairPlanner
from taintforge_env.requirement_extractor import RequirementExtractor
from tests import test_fork_file_observation as trace
from tests import test_fork_observation as stdio
from tests.test_unified_finalization import ObservedExecutor, document
from tests.test_unified_pipeline import fake_toolchain

DEVICE = "/etc/device.conf"
PARENT = "/etc/parent.conf"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def missing(path, pid):
    native = b'openat(AT_FDCWD, "' + trace.escaped(path.encode()) + b'", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
    guest = f'{pid} openat(AT_FDCWD,"{path}",O_RDONLY) = -1 errno=2 (No such file or directory)\n'.encode()
    return native, guest


class SelectionTests(unittest.TestCase):
    def setUp(self):
        fixture = trace.FileEvidenceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.t, self.f = fixture, fixture.f
        self.f.context.iteration = SimpleNamespace(index=0)
        self.binding = dict(self.f.binding, iteration_index=0)
        self.case = self.f.case
        del self.case["required_file"]
        self.case["file_candidates"] = {PARENT: sha(b"gray"), DEVICE: sha(b"blue")}
        self.f.stdout.write_bytes(b"")
        self.exit_code(10)

    def exit_code(self, code):
        path = self.f.logs / "phase1/child/events.jsonl"
        events = [json.loads(row) for row in path.read_bytes().splitlines()]
        for event in events:
            if event["event_type"] == "process_exit_requested":
                event["data"]["status"] = code
        path.write_text("".join(json.dumps(row) + "\n" for row in events))

    def observe(self, paths=(DEVICE,), *, parent=PARENT, before=False, terminal=True, guest_only=b""):
        f = self.f
        a, b = missing(parent, 11) if parent else (b"", b"")
        f.parent.write_bytes(a + stdio.native_stderr(b) + f.terminal)
        native = guest = b""
        for path in paths:
            a, b = missing(path, 12)
            native += a
            guest += b
        if before:
            native, guest = native + f.read_call, guest + f.guest_read
        else:
            native, guest = f.read_call + native, f.guest_read + guest
        f.child.write_bytes(native + stdio.native_stderr(guest + guest_only)
                            + (b"+++ exited with 10 +++\n" if terminal else b""))
        return f.verify()

    def authorize(self, family):
        return fork_selection.authorized_file(family, self.case, self.binding)

    def test_selects_by_role_independent_of_path_and_order(self):
        for parent, child in ((PARENT, DEVICE), (DEVICE, PARENT)):
            for reverse in (True, False):
                self.case["file_candidates"] = dict(sorted(self.case["file_candidates"].items(), reverse=reverse))
                family = self.observe([child], parent=parent)
                self.assertEqual(family["status"], "complete", family)
                self.assertEqual(self.authorize(family), {"path": child, "sha256": self.case["file_candidates"][child]})
                self.assertEqual([(o["pid"], o["path"]) for o in family["file_dependencies"]], [(11, parent), (12, child)])
                self.assertFalse(family["goal_reached"])

    def test_no_candidate_for_parent_only_early_shared_or_ambiguous_open(self):
        for kwargs, status in ((dict(paths=[]), "no_eligible_child_open"),
                               (dict(before=True), "no_eligible_child_open"),
                               (dict(parent=DEVICE), "shared_path"),
                               (dict(paths=[DEVICE, PARENT], parent=None), "ambiguous_child_files"),
                               (dict(guest_only=missing("/etc/other", 12)[1]), "outside_catalog")):
            with self.subTest(kwargs=kwargs):
                family = self.observe(**kwargs)
                self.assertEqual(family["file_selection"], status, family)
                self.assertIsNone(self.authorize(family))

    def test_unconfirmed_terminal_different_pid_or_missing_observer(self):
        result = self.observe(terminal=False)
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(self.authorize(result))
        for native, guest in ((self.t.native_missing, b""), (b"", self.t.guest_missing),
                              (self.t.native_missing, self.t.guest_missing.replace(b"12 open", b"11 open")),
                              (self.t.native_missing, self.t.guest_missing.replace(b"errno=2", b"errno=13")),
                              (self.t.native_missing, self.t.guest_missing.replace(b"RDONLY", b"WRONLY"))):
            self.f.child.write_bytes(self.f.read_call + native + stdio.native_stderr(self.f.guest_read + guest)
                                     + b"+++ exited with 10 +++\n")
            result = self.f.verify()
            self.assertEqual(result["status"], "incomplete", result)
            self.assertIsNone(self.authorize(result))

    def test_revalidates_serialized_choice(self):
        family = json.loads(json.dumps(self.observe()))
        self.assertIsNotNone(self.authorize(family))
        for field, value in (("input_sha256", "0" * 64), ("attempt_id", "older"),
                             ("session_id", "foreign"), ("status", "incomplete"), ("input_reader", "parent"),
                             ("file_dependencies", []), ("applied_file", self.t.spec)):
            self.assertIsNone(self.authorize(dict(family, **{field: value})), field)
        for key, value in (("role", "parent"), ("pid", 11), ("after_input", False),
                           ("expected_sha256", "a" * 64), ("path", PARENT)):
            bad = dict(family["file_observation"], **{key: value})
            self.assertIsNone(self.authorize(dict(family, file_observation=bad,
                                                   file_dependencies=[family["file_dependencies"][0], bad])))
        self.assertIsNone(fork_selection.authorized_file(family, self.case, dict(self.binding, iteration_index=1)))

    def test_merged_trace_alone_cannot_authorize_in_a_fork_case(self):
        event = dict(event="syscall", execution_context="guest", pid=11, syscall="open",
                     args=f'"{PARENT}", O_RDONLY', path=PARENT, errno="ENOENT")
        for case in (stdio.make_case(), self.case):
            bundle = ObservationBundle(run_dir=self.f.run, runtime_config={"fork_case": case},
                                       syscall_events=(event,))
            requirements = RequirementExtractor().extract(bundle)
            planner = RepairPlanner(supplied_files={PARENT: SuppliedFile(b"gray")})
            plan = planner.plan(requirements, source_requirements="runtime_requirements.json", source_sha256="b" * 64)
            self.assertEqual(len(plan.decisions), 1)
            self.assertFalse(plan.decisions[0].automatic_allowed)

    def test_child_failure_and_clean_parent_exit_required(self):
        family = self.observe()
        for role, changes in (("parent", {"returncode": 1, "exit_code": 1}),
                              ("child", {"returncode": 0, "exit_code": 0}),
                              ("child", {"returncode": -11, "exit_code": None, "signal": 11}),
                              ("child", {"terminal_observed": False})):
            processes = dict(family["processes"])
            processes[role] = dict(processes[role], **changes)
            self.assertIsNone(self.authorize(dict(family, processes=processes)))

    def test_reversed_observer_order_and_foreign_descriptor(self):
        a, b = missing(DEVICE, 12)
        c, d = missing(PARENT, 12)
        self.exit_code(0)
        self.f.stdout.write_bytes(stdio.RESPONSE)
        for raw, guest in ((a + c, d + b),
                           (self.t.native.replace(b"read(5<", b"read(6<"), self.t.guest),
                           (self.t.native.replace(self.t.host, b"/etc/parent.conf"), self.t.guest)):
            self.assertEqual(self.t.observe(raw, guest)["status"], "incomplete")

    def test_digest_eof_and_selection_required_on_retry(self):
        self.exit_code(0)
        self.f.stdout.write_bytes(stdio.RESPONSE)
        for spec, raw, guest, success in (
            (self.t.spec, self.t.native, self.t.guest, True),
            (dict(path=PARENT, sha256=sha(b"gray")), self.t.native, self.t.guest, False),
            (self.t.spec, self.t.native.replace(trace.escaped(b"bl"), trace.escaped(b"xx")), self.t.guest, False),
            (self.t.spec, self.t.native.replace(self.t.read(b"", 1), b""),
             self.t.guest.replace(b"12 read(5,0xa4,1) = 0\n", b""), False)):
            with patch.object(fork_selection, "applied_file", return_value=spec):
                family = self.t.observe(raw, guest)
            self.assertEqual(family["goal_reached"], success, family)
            self.assertEqual(family["repair_verified"], success)
            self.assertIsNone(self.authorize(family))

    def test_catalog_bounds_and_no_candidates_from_external_case(self):
        for candidates in ({}, {"/proc/1/status": b"x"}, {"/etc/../private": b"x"},
                           {DEVICE: b"x" * 4097}, {f"/etc/{i}": b"x" for i in range(17)}):
            with self.assertRaises(ValueError):
                fork_selection.catalog_hashes({path: SuppliedFile(data) for path, data in candidates.items()})
        path = self.f.run / "case.json"
        path.write_text(json.dumps(self.case))
        with self.assertRaises(ValueError):
            fork_observation.read_case(path)


def fork_events(run, child_code):
    """Add the two per-PID event streams to the test executor's Phase 1 manifest."""
    phase = run / "logs/phase1"
    (phase / "child").mkdir()
    first = json.loads((phase / "events.jsonl").read_bytes().splitlines()[0])
    first["data"]["profile"] = "linux-i386-one-fork-v1"
    fork = dict(parent_pid=11, child_pid=12, syscall_nr=2, clone_flags=0, fork_trace_seq=8)
    for pid, directory, code, name in ((11, phase, 0, "process_fork"), (12, phase / "child", child_code, "process_fork_child")):
        instance = first["analysis_instance_id"] + ("-child" if pid == 12 else "")
        events = [("analysis_started", first["data"]), (name, fork),
                  ("process_exit_requested", dict(pid=pid, status=code)), ("analysis_finished", {})]
        with (directory / "events.jsonl").open("w") as stream:
            for i, (kind, data) in enumerate(events, 1):
                row = dict(first, analysis_instance_id=instance, trace_seq=6+i, event_type=kind,
                           event_seq=i, event_id=f"{instance}:{i}", data=data)
                print(json.dumps(row), file=stream)
    manifest = document(phase / "capture_manifest.json")
    raw = (phase / "events.jsonl").read_bytes()
    manifest["event_count"] = len(events)
    manifest["artifacts"]["events"].update(size=len(raw), sha256=sha(raw))
    (phase / "capture_manifest.json").write_text(json.dumps(manifest))


class ForkExecutor(ObservedExecutor):
    """Only guest execution is simulated. The catalog, planner, snapshots and receipts are real."""
    ambiguous = False

    def run(self, command, **kwargs):
        if "scripts/plan_repairs.py" in command:
            return SubprocessCommandExecutor().run(command, **kwargs)
        result = super().run(command, **kwargs)
        if "unshare" in command and str(command[-1]).endswith("run_prebuilt_sandbox.sh"):
            run = Path(command[-1]).parent
            self.records(run)
        return result

    def records(self, run):
        logs = run / "logs"
        (logs / "fork/namespace").write_text("pid:[23456]\n")
        parent, first = missing(PARENT, 11)
        (logs / "fork/native.11").write_bytes(parent + stdio.native_stderr(first) + b"+++ exited with 0 +++\n")
        stdin = run / "config/fork.stdin"
        stdout = logs / "runtime_stdout.log"
        raw = b'read(0<' + bytes(stdin) + b'>, "' + trace.escaped(stdin.read_bytes()) + b'", 4) = 4\n'
        guest = b"12 read(0,0x14100,4) = 4\n"
        path = self.rootfs / DEVICE.lstrip("/")
        output = b""
        if path.exists():
            code = 0
            data = path.read_bytes()
            output = b"PING:" + data + b"\n"
            fd = b"5<" + bytes(path) + b">"
            raw += b'openat(AT_FDCWD, "' + trace.escaped(DEVICE.encode()) + b'", O_RDONLY) = ' + fd + b'\n'
            raw += b'read(' + fd + b', "' + trace.escaped(data) + b'", 4) = 4\n'
            raw += b'read(' + fd + b', "", 1) = 0\nclose(' + fd + b') = 0\n'
            raw += b'write(1<' + bytes(stdout) + b'>, "' + trace.escaped(output) + b'", 10) = 10\n'
            guest += (b'12 openat(AT_FDCWD,"/etc/device.conf",O_RDONLY) = 5\n12 read(5,0xa0,4) = 4\n'
                      b'12 read(5,0xa4,1) = 0\n12 close(5) = 0\n12 write(1,0x14000,10) = 10\n')
        else:
            code = 10
            for name in ((DEVICE, PARENT) if self.ambiguous else (DEVICE,)):
                a, b = missing(name, 12)
                raw += a
                guest += b
        stdout.write_bytes(output)
        (logs / "fork/native.12").write_bytes(raw + stdio.native_stderr(guest) + f"+++ exited with {code} +++\n".encode())
        (logs / "qemu_strace.log").write_bytes(first + b"11 exit(0)\n" + guest + f"12 exit({code})\n".encode())
        fork_events(run, code)


@unittest.skipUnless(all(shutil.which(x) for x in ("as", "ld", "gcc", "true")), "needs ELF build tools")
class SelectionPipelineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        qemu, plugin = fake_toolchain(self.root / "tools")
        binary, obj = self.root / "fixture", self.root / "fixture.o"
        subprocess.run(["as", "--32", "-o", obj, cli.PROJECT_ROOT / "tests/phase2_fork_file.S"], check=True)
        subprocess.run(["ld", "-m", "elf_i386", "-static", "-o", binary, obj], check=True)
        case = self.root / "case.json"
        case.write_text(json.dumps({"stdin_base64": base64.b64encode(b"PING").decode(),
                                    "expected_stdout_base64": base64.b64encode(b"PING:blue\n").decode()}))
        self.out = self.root / "out"
        args = ["run", "--fork-case", str(case), "--out", str(self.out), "--binary", str(binary),
                "--qemu", str(qemu), "--plugin", str(plugin), "--network", "none", "--max-iterations", "3"]
        for path, data in ((PARENT, b"gray"), (DEVICE, b"blue")):
            source = self.root / Path(path).name
            source.write_bytes(data)
            args.extend(["--repair-file", f"{path}={source}"])
        self.launch = cli.prepare(cli.parser().parse_args(args))
        self.executor = ForkExecutor()

    def step(self, expected=0):
        def factory(config):
            return PrebuiltRootfsRunner(config, executor=self.executor)
        with patch.object(PrebuiltRootfsRunner, "_check_host_dependencies"):
            report, code = cli.run_session(self.out, self.launch, max_steps=1, runner_factory=factory)
        self.assertEqual(code, expected, report.get("error", report.get("stop_reason")))
        return report

    def test_only_child_file_installed_and_verified_after_resume(self):
        first = self.step()
        self.assertEqual(first["outcome"], "paused", first.get("stop_reason"))
        before, = first["fork_file_attempts"]
        self.assertEqual([item["resource"] for item in before["repair_plan"] if item["automatic_allowed"]], [DEVICE])
        parent, child = before["process_family"]["file_dependencies"]
        self.assertEqual((parent["reason"], parent["selected_for_repair"]), ("parent_access", False))
        self.assertEqual((child["errno"], child["selected_for_repair"]), ("ENOENT", True))
        script = (Path(first["run_dir"]) / "run_prebuilt_sandbox.sh").read_text()
        for path in (PARENT, DEVICE):
            self.assertIn(" -P " + path + " ", script)
        report = self.step()
        self.assertEqual(report["stop_reason"], "goal_reached")
        previous, after = report["fork_file_attempts"]
        self.assertEqual(previous, before)
        self.assertNotEqual(before["attempt_id"], after["attempt_id"])
        self.assertEqual(after["repair_application"]["source_attempt_id"], before["attempt_id"])
        self.assertEqual(after["repair_application"]["plan_sha256"], before["repair_plan_sha256"])
        self.assertTrue(after["process_family"]["repair_verified"])
        self.assertEqual((self.executor.rootfs / "etc/device.conf").read_bytes(), b"blue")
        self.assertFalse((self.executor.rootfs / "etc/parent.conf").exists())

    def test_two_candidates_cannot_be_applied(self):
        self.executor.ambiguous = True
        report = self.step()
        row, = report["fork_file_attempts"]
        self.assertEqual(row["process_family"]["file_selection"], "ambiguous_child_files")
        self.assertFalse(any(d["automatic_allowed"] for d in row["repair_plan"]))
        self.assertEqual(report["stop_reason"], "no_automatic_repairs")

    def test_foreign_repair_receipt_blocks_successful_reply(self):
        self.assertEqual(self.step()["outcome"], "paused")
        original = PrebuiltRootfsRunner._save_execution

        def substitute_receipt(runner, context, guest_exit_code):
            path = context.iteration_dir / "repair_application.json"
            receipt = document(path)
            receipt["plan_sha256"] = "0" * 64
            path.write_text(json.dumps(receipt))
            return original(runner, context, guest_exit_code)

        with patch.object(PrebuiltRootfsRunner, "_save_execution", substitute_receipt):
            report = self.step(expected=1)
        family = report["execution"]["process_family"]
        self.assertEqual(family["status"], "incomplete")
        self.assertEqual(family["response_writer"], "child")
        self.assertFalse(family["goal_reached"])
        self.assertFalse(family["repair_verified"])

    def test_edited_catalog_blocks_resume(self):
        self.assertEqual(self.step()["outcome"], "paused")
        path = Path(self.launch["template_run_dir"]) / "config" / CATALOG
        path.write_bytes(path.read_bytes() + b" ")
        second = self.step(expected=1)
        self.assertEqual(second["outcome"], "intervention_required")
        self.assertEqual(second["total_iterations"], 1)
