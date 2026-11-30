"""The benign quota fixture must wait for its own post-retirement observation."""
import copy
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import run_network_capsule_e2e as net6, run_network_stability_e2e as stability
from taintforge_env.network_runtime import NetworkRuntimeLimits, NetworkRuntimeOwner
from taintforge_env.prebuilt_runner import PrebuiltRootfsRunner


def read(path):
    return json.loads(path.read_bytes())


class BudgetGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.run = self.root / "run"
        (self.run / "logs").mkdir(parents=True)
        (self.root / "rootfs").mkdir()
        self.context = SimpleNamespace(run_dir=self.run, execution_rootfs=self.root / "rootfs",
            attempt_contract=SimpleNamespace(attempt_id="budget", contract_sha256="1" * 64))
        self.gate = dict(status="ready", attempt_id="budget", attempt_contract_sha256="1" * 64,
            lifecycle_attempt="life", qemu_pid=123, observed_monotonic_ns=4,
            retirement=dict(status="verified", phase1_retired=True, observer_completed=False,
                            observer_journal_sha256="2" * 64))
        self.state = dict(termination_reason=None, budget_usage=dict(total_connections=0, received_bytes=0,
                                                                   sent_bytes_reserved=0))
        self.backend = SimpleNamespace(runtime=SimpleNamespace(snapshot=lambda: self.state))
        self.runner = net6.ReceiveBudgetRunner.__new__(net6.ReceiveBudgetRunner)
        self.path = self.run / "logs/net6_budget_grant.json"

    def test_real_directory_lock_is_acquired_only_after_a_matching_verified_probe(self):
        pending = threading.Event()
        release = threading.Event()

        def probe(*args, **kwargs):
            if not release.is_set():
                pending.set()
                return {"status": "pending"}
            return self.gate

        def guest(*args, **kwargs):
            fd = os.open(self.context.execution_rootfs, os.O_DIRECTORY | os.O_RDONLY)
            try:
                self.assertTrue(pending.wait(2))
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                release.set()
                limit = time.monotonic() + 2
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return 143
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    self.assertLess(time.monotonic(), limit)
                    time.sleep(.002)
            finally:
                os.close(fd)

        with patch.object(self.runner, "_fault_probe", side_effect=probe), \
             patch.object(PrebuiltRootfsRunner, "_execute_guest", side_effect=guest):
            self.assertEqual(self.runner._execute_guest(self.context, network_backend=self.backend), 143)
        self.assertEqual(read(self.path)["status"], "granted")
        fd = os.open(self.context.execution_rootfs, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)

    def test_foreign_unverified_and_early_traffic_cannot_authorize_the_guest(self):
        fd = os.open(self.context.execution_rootfs, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        for scenario in ("foreign", "unverified", "connection"):
            gate = copy.deepcopy(self.gate)
            if scenario == "foreign":
                gate["attempt_id"] = "other"
            if scenario == "unverified":
                gate["retirement"]["phase1_retired"] = False
            self.state["budget_usage"]["total_connections"] = int(scenario == "connection")
            with self.subTest(scenario=scenario), patch.object(self.runner, "_fault_probe", return_value=gate):
                self.runner._grant(self.context, self.backend, fd, threading.Event(), threading.Lock())
                self.assertEqual(read(self.path)["status"], "failed")
                probe = os.open(self.context.execution_rootfs, os.O_DIRECTORY | os.O_RDONLY)
                try:
                    fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
                finally:
                    os.close(probe)

    def test_exit_before_probe_and_preexisting_directory_lock(self):
        with patch.object(PrebuiltRootfsRunner, "_execute_guest", return_value=14):
            self.assertEqual(self.runner._execute_guest(self.context, network_backend=self.backend), 14)
        self.assertEqual(read(self.path)["status"], "cancelled")
        fd = os.open(self.context.execution_rootfs, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with patch.object(PrebuiltRootfsRunner, "_execute_guest") as guest, self.assertRaises(BlockingIOError):
            self.runner._execute_guest(self.context, network_backend=self.backend)
        guest.assert_not_called()

    def test_saved_receipt_binds_the_stop_after_the_grant_and_the_actual_quota(self):
        grant = dict(status="granted", gate=self.gate, attempt_id="budget", grant_started_ns=5,
                     connections_before_grant=0, received_before_grant=0)
        binding = dict(attempt_id="budget", attempt_contract_sha256="1" * 64, lifecycle_attempt="life")
        stop = dict(reason="network_receive_budget_exceeded", observed_monotonic_ns=6)
        capsule = dict(qemu_pid=123, network_termination=stop)
        network = dict(attempt_id="budget", termination_reason=stop["reason"], limits=dict(max_received_bytes=12),
                       budget_usage=dict(received_bytes=6, received_reserved=0))
        for path, obj in (("config/capsule_binding.json", binding), ("config/capsule_result.json", capsule),
                          ("logs/network_runtime_status.json", network)):
            net6.write_json(self.run / path, obj)
        self.assertEqual(net6.verify_budget_grant(self.run, grant)["status"], "verified")
        for key, value in (("grant_started_ns", 3), ("grant_started_ns", 7), ("attempt_id", "another"),
                           ("received_before_grant", 1)):
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                net6.verify_budget_grant(self.run, {**grant, key: value})
        network["limits"]["max_received_bytes"] = 13
        net6.write_json(self.run / "logs/network_runtime_status.json", network)
        with self.assertRaisesRegex(RuntimeError, "12-byte limit"):
            net6.verify_budget_grant(self.run, grant)

    def test_stability_uses_the_budget_runner_and_preserves_the_independent_audit(self):
        chosen = []

        def observe(root, name, *args, runner_factory):
            chosen.append(runner_factory)
            raise RuntimeError("selection captured")

        with patch.object(stability, "host_snapshot", return_value={}), \
             patch.object(net6, "run_case", side_effect=observe):
            stability.run_audited_case(self.root / "receive_budget", "capsule", "receive_budget", [None] * 3)
        self.assertEqual(chosen, [stability.AuditedReceiveBudgetRunner])
        self.assertTrue(issubclass(chosen[0], net6.ReceiveBudgetRunner))
        self.assertIs(chosen[0]._execute_guest, stability.OwnershipMixin._execute_guest)

    def test_storage_monitor_is_attached_to_the_same_audited_runner(self):
        storage = SimpleNamespace(observe_copy=object())
        selected = []

        def initialize(instance, config):
            instance.controller = SimpleNamespace()

        def capture(root, name, *args, runner_factory):
            selected.append(runner_factory(None))
            raise RuntimeError("selection captured")

        with patch.object(stability.AuditedReceiveBudgetRunner, "__init__", new=initialize), \
             patch.object(stability, "host_snapshot", return_value={}), \
             patch.object(net6, "run_case", side_effect=capture):
            stability.run_audited_case(self.root / "monitored", "capsule", "receive_budget",
                                       [None] * 3, storage=storage)
        self.assertEqual(len(selected), 1)
        self.assertIsInstance(selected[0], stability.AuditedReceiveBudgetRunner)
        self.assertIs(selected[0].controller.artifact_copy_monitor, storage.observe_copy)

    def test_direct_budget_case_preserves_the_original_failure_if_guest_never_started(self):
        def session(pipeline, launch, *, max_steps, runner_factory):
            self.assertIs(runner_factory, net6.ReceiveBudgetRunner)
            (pipeline / "session/iterations/0000/run").mkdir(parents=True)
            return {"error": "capsule could not start"}, 1

        with patch.object(net6, "prepare", return_value={}), patch.object(net6, "run_session", side_effect=session), \
             patch.object(net6, "validate_attempt", side_effect=RuntimeError("capsule could not start")):
            with self.assertRaisesRegex(RuntimeError, "capsule could not start"):
                net6.run_case(self.root / "case", "receive_budget", "qemu", "plugin", "observer")
        self.assertEqual(read(self.root / "case/input/build.json")["definitions"]["NET6_BUDGET_GATE_MS"], 30000)


@unittest.skipUnless(os.environ.get("TF_NET6_QEMU"), "selected Linux/i386 QEMU required")
class BudgetGuestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.guest_dir = self.root / "guest"
        self.guest_dir.mkdir()
        self.qemu = str(Path(os.environ["TF_NET6_QEMU"]).resolve(strict=True))

    def test_ungranted_guest_exits_without_a_tcp_connection(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            binary = net6.build_guest(self.root / "input", port=listener.getsockname()[1], work=1, budget_gate_ms=200)
            result = subprocess.run([self.qemu, str(binary)], cwd=self.guest_dir, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 14, result.stderr)
            self.assertEqual(result.stdout, b"")
            listener.setblocking(False)
            with self.assertRaises(BlockingIOError):
                listener.accept()

    def test_guest_waits_then_its_own_dialogue_trips_the_twelve_byte_quota(self):
        with socket.socket() as pick:
            pick.bind(("127.0.0.1", 0))
            port = pick.getsockname()[1]
        binary = net6.build_guest(self.root / "input", port=port, work=1, budget_gate_ms=10000)
        store = net6.policy_and_store(self.root, "receive_budget", port=port, remote="127.0.0.1")
        logs = self.root / "logs"
        owner = NetworkRuntimeOwner(self.root / "ledger", logs, attempt_id="budget-guest",
                                    limits=NetworkRuntimeLimits.parse({"max_received_bytes": 12}))
        self.addCleanup(owner.close)
        args = [sys.executable, "-B", "-m", "scripts.start_network_replay", "--policy", str(self.root / "policy.json"),
                "--store", str(store.root), "--expected-store-sha256", store.validate()["store_sha256"],
                "--log-dir", str(logs / "replay"), "--runtime", str(owner.client_path)]
        with subprocess.Popen(args, cwd=net6.PROJECT, stdout=subprocess.DEVNULL) as responder:
            try:
                deadline = time.monotonic() + 5
                while owner.snapshot()["ready_listeners"] != 1:
                    self.assertIsNone(responder.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.01)
                with subprocess.Popen([self.qemu, str(binary)], cwd=self.guest_dir,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as guest:
                    try:
                        # Wait for the fixture's directory fd, so slow QEMU startup cannot give a false pass.
                        deadline = time.monotonic() + 5
                        proc_fds = Path(f"/proc/{guest.pid}/fd")
                        while not any(fd.resolve(strict=False) == self.guest_dir for fd in proc_fds.iterdir()):
                            self.assertIsNone(guest.poll())
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(.01)
                        time.sleep(.25)
                        self.assertEqual(owner.snapshot()["budget_usage"]["total_connections"], 0)
                        fd = os.open(self.guest_dir, os.O_DIRECTORY | os.O_RDONLY)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX)
                            stdout, stderr = guest.communicate(timeout=5)
                        finally:
                            os.close(fd)
                        self.assertEqual(guest.returncode, 14, stderr)
                        self.assertEqual(stdout, b"")
                    finally:
                        if guest.poll() is None:
                            guest.kill()
            finally:
                if responder.poll() is None:
                    responder.terminate()
                try:
                    responder.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    responder.kill()
                    raise
        status = owner.close()
        self.assertEqual(status["termination_reason"], "network_receive_budget_exceeded")
        self.assertEqual(status["budget_usage"]["received_bytes"], 6)
        self.assertEqual(status["remaining_resources_total"], 0)
