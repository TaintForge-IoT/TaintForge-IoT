from __future__ import annotations

import asyncio
import errno
import gc
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from taintforge_env.controlled_network_backend import ControlledNetworkBackend, ControlledNetworkConfig, ControlledNetworkError
from taintforge_env.network_aggregation import aggregate_network_events
from taintforge_env.network_owner_diagnostics import OWNER_DIAGNOSTIC_FILE
from taintforge_env.network_process import CapturedNetworkProcess
from taintforge_env.network_runtime import (NetworkRuntimeOwner, NetworkRuntimeClient, NetworkRuntimeLimits,
                                           NetworkRuntimeError, NetworkFile, _CURRENT, ledger_lock,
                                           network_write, proc_self, process_start)
from taintforge_env.network_runtime_transport import start_server
from tests.test_controlled_network_backend import FakeExecutor, FakeProcess, FakeSupervisor, FakePortAllocator


PROJECT = Path(__file__).resolve().parents[1]


class NetworkLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.owners, self.processes = [], []

    def tearDown(self):
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        for owner in self.owners:
            owner.close()

    def owner(self, **limits):
        owner = NetworkRuntimeOwner(self.root / f"control-{len(self.owners)}", self.logs,
            attempt_id="lifecycle", limits=NetworkRuntimeLimits.parse(limits))
        self.owners.append(owner)
        return owner

    def assert_output_fds_closed(self):
        for fd in Path("/proc/self/fd").iterdir():
            try:
                target = fd.readlink()
            except FileNotFoundError:
                continue
            self.assertNotEqual(target.parent, self.logs, str(target))

    def backend(self):
        run = self.root / "run"
        (run / "config").mkdir(parents=True, exist_ok=True)
        (run / "logs").mkdir(exist_ok=True)
        policy = run / "config/policy.json"
        policy.write_text('{"services":[],"catch_all":{"enabled":false}}')
        return ControlledNetworkBackend(ControlledNetworkConfig(PROJECT, run, policy, "lifecycle", 0,
            process_start_grace_seconds=0), executor=FakeExecutor(), process_supervisor=FakeSupervisor(),
            port_allocator=FakePortAllocator())

    def exercise_signal_timeout(self, *, deliver_on, shutdown_ms, expect_failure=False):
        owner = self.owner(shutdown_timeout_ms=shutdown_ms)
        process = CapturedNetworkProcess([sys.executable, "-c", "import time; time.sleep(60)"],
            cwd=PROJECT, stdout_path=self.logs / "stdout", stderr_path=self.logs / "stderr", runtime=owner)
        self.processes.append(process)
        backend = self.backend()
        backend.runtime, backend.processes = owner, [process]
        calls = []

        def timed_out(command, *, timeout, **kwargs):
            self.assertEqual(command[:2], ["sudo", "-n"])
            sig = signal.Signals(int(command[4]))
            self.assertEqual(command[-2:], ["--", f"-{process.process.pid}"])
            calls.append((sig, timeout))
            if sig == deliver_on:
                os.killpg(process.process.pid, sig)
            raise subprocess.TimeoutExpired(command, timeout)

        with patch.object(process, "command", ["sudo", "test-responder"]), \
             patch("taintforge_env.network_process.subprocess.run", side_effect=timed_out):
            if expect_failure:
                with self.assertRaises(ControlledNetworkError) as failure:
                    backend._stop_services()
                self.assertIn("signal helper", str(failure.exception))
                self.assertTrue(process._group_alive())
                self.assertEqual(backend.processes, [process])
            else:
                backend._stop_services()
                self.assertFalse(process._group_alive())
                self.assertFalse(any(thread.is_alive() for thread in process.threads))
                self.assertEqual(backend.processes, [])
        return calls

    def test_timed_out_term_helper_with_confirmed_group_exit(self):
        calls = self.exercise_signal_timeout(deliver_on=signal.SIGTERM, shutdown_ms=5000)
        self.assertEqual([sig for sig, _ in calls], [signal.SIGTERM])
        self.assertGreater(calls[0][1], 0.2)
        self.assertLess(calls[0][1], 3.0)

    def test_timed_out_term_escalates_and_confirms_kill(self):
        calls = self.exercise_signal_timeout(deliver_on=signal.SIGKILL, shutdown_ms=500)
        self.assertEqual([sig for sig, _ in calls], [signal.SIGTERM, signal.SIGKILL])

    def test_two_unconfirmed_helpers_leave_live_group_in_inventory(self):
        calls = self.exercise_signal_timeout(deliver_on=None, shutdown_ms=200, expect_failure=True)
        self.assertEqual([sig for sig, _ in calls], [signal.SIGTERM, signal.SIGKILL])

    def test_timeout_without_group_identity_cannot_be_cleared_by_leader_exit(self):
        process = CapturedNetworkProcess.__new__(CapturedNetworkProcess)
        process.command, process.proc_pid, process.birth = ["sudo"], None, None
        backend = self.backend()
        backend.processes = [process]
        timeout = subprocess.TimeoutExpired(["sudo", "-n", "kill"], 0.2)
        with patch.object(process, "_signal", side_effect=timeout), patch.object(process, "wait", return_value=0):
            with self.assertRaisesRegex(ControlledNetworkError, "timed out"):
                backend._stop_services()
        self.assertEqual(backend.processes, [process])

    def test_signal_identity_error_is_fatal_after_wait(self):
        process = CapturedNetworkProcess.__new__(CapturedNetworkProcess)
        process.command, process.proc_pid, process.birth = ["sudo"], 31, "123"
        process.runtime = self.owner()
        backend = self.backend()
        backend.processes = [process]
        with patch("taintforge_env.network_process.process_start", return_value="456"), \
             patch("taintforge_env.network_process.subprocess.run") as privileged, \
             patch.object(process, "wait", return_value=0):
            with self.assertRaisesRegex(ControlledNetworkError, "identity changed"):
                backend._stop_services()
        privileged.assert_not_called()

    def test_payload_alias_is_created_once_for_many_events(self):
        source = self.logs / "network_host"
        source.mkdir()
        payload = source / "payload.bin"
        payload.write_bytes(b"hello")
        events = [{"event": "tcp_data", "timestamp_utc": str(i), "payload_file": "payload.bin"} for i in range(10)]
        (source / "network_events.jsonl").write_text("".join(json.dumps(event) + "\n" for event in events))
        result = aggregate_network_events(self.logs)
        paths = list((self.logs / "network_payloads").iterdir())
        self.assertEqual(len(paths), 1)
        self.assertTrue(os.path.samefile(payload, paths[0]))
        self.assertEqual(result["unique_payloads"], 1)
        references = {json.loads(line)["payload_file"] for line in (self.logs / "network_events.jsonl").read_text().splitlines()}
        self.assertEqual(len(references), 1)
        self.assertEqual(aggregate_network_events(self.logs)["unique_payloads"], 1)

    def test_sigkill_reclaims_real_responder_leases_with_procfs_pid_identity(self):
        owner = self.owner()
        self.assertIsNotNone(process_start(proc_self()))
        ready = self.root / "ready"
        code = """import sys,time
from pathlib import Path
from taintforge_env.network_runtime import NetworkRuntimeClient
c=NetworkRuntimeClient(sys.argv[1]); c.call('listen'); c.call('slot',kind='tcp')
Path(sys.argv[2]).write_text('ready'); time.sleep(60)
"""
        process = subprocess.Popen([sys.executable, "-c", code, str(owner.client_path), str(ready)],
                                   cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT)})
        self.processes.append(process)
        deadline = time.monotonic() + 3
        while not ready.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(owner.snapshot()["ready_listeners"], 1)
        self.assertEqual(owner.snapshot()["budget_usage"]["active_jobs"], 1)
        process.kill()
        process.wait(timeout=2)
        status = owner.close()
        self.assertEqual(status["cleanup_status"], "cleaned")
        self.assertEqual(status["ready_listeners"], 0)
        self.assertEqual(status["budget_usage"]["active_jobs"], 0)

    def test_standalone_stdout_and_setup_failure_leave_no_owner_thread(self):
        from taintforge_env.network_runtime import run_network_service
        async def noisy():
            print("x" * 5000)
        with self.assertRaises(NetworkRuntimeError):
            asyncio.run(run_network_service(noisy, log_dir=self.logs,
                        limits=NetworkRuntimeLimits.parse({"max_log_bytes": 4096})))
        status = json.loads((self.logs / "network_runtime_status.json").read_text())
        self.assertEqual(status["termination_reason"], "network_log_budget_exceeded")
        self.assertEqual(status["cleanup_status"], "cleaned")
        self.assertLess(sum(p.stat().st_size for p in self.logs.iterdir() if p.is_file()), 4096)
        with self.assertRaisesRegex(ValueError, "fresh empty"):
            asyncio.run(run_network_service(noisy, log_dir=self.logs))
        empty = self.root / "setup-failed"
        with self.assertRaises(NetworkRuntimeError):
            asyncio.run(run_network_service(noisy, log_dir=empty,
                        limits=NetworkRuntimeLimits.parse({"max_log_files": 1})))
        self.assertFalse(any(p.name.startswith('.runtime-') for p in empty.iterdir()))

    def test_exited_leader_does_not_hide_a_live_owned_process_group(self):
        owner = self.owner(shutdown_timeout_ms=500)
        ready = self.root / "descendant-ready"
        child = ("import os,signal,sys,time; from pathlib import Path; "
                 "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                 "os.close(1); os.close(2); Path(sys.argv[1]).write_text('ready'); time.sleep(60)")
        code = ("import subprocess,sys,time; from pathlib import Path; "
                "subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2]]); "
                "p=Path(sys.argv[2]); exec('while not p.exists(): time.sleep(.005)')")
        process = CapturedNetworkProcess([sys.executable, "-c", code, child, str(ready)], cwd=PROJECT,
            stdout_path=self.logs / "parent.stdout", stderr_path=self.logs / "parent.stderr", runtime=owner)
        self.processes.append(process)
        deadline = time.monotonic() + 3
        while not ready.exists() or process.poll() is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        with self.assertRaises(subprocess.TimeoutExpired):
            process.wait(timeout=0.02)
        backend = self.backend()
        backend.runtime, backend.processes = owner, [process]
        backend._stop_services()
        self.assertFalse(process._group_alive())
        self.assertEqual(backend.processes, [])

    def test_aggregation_sorts_unsorted_sources_without_an_event_list(self):
        for name, values in [("host", ["3", "1"]), ("loopback", ["4", "2"])]:
            source = self.logs / ("network_" + name)
            source.mkdir()
            (source / "network_events.jsonl").write_text("".join(json.dumps({"timestamp_utc": value, "event": "data"}) + "\n" for value in values))
        aggregate_network_events(self.logs)
        values = [json.loads(line)["timestamp_utc"] for line in (self.logs / "network_events.jsonl").read_text().splitlines()]
        self.assertEqual(values, ["1", "2", "3", "4"])

    def test_aggregation_rejects_payload_traversal_and_symlinks(self):
        source = self.logs / "network_host"
        source.mkdir()
        events = source / "network_events.jsonl"
        for name in ("../outside", "/tmp/outside"):
            events.write_text(json.dumps({"payload_file": name}) + "\n")
            with self.assertRaises(NetworkRuntimeError):
                aggregate_network_events(self.logs)
        (source / "payload").symlink_to(self.root / "outside")
        events.write_text(json.dumps({"payload_file": "payload"}) + "\n")
        with self.assertRaises(NetworkRuntimeError):
            aggregate_network_events(self.logs)

    def test_aggregation_rejects_oversized_line_before_json_decode(self):
        source = self.logs / "network_host"
        source.mkdir()
        (source / "network_events.jsonl").write_bytes(b"x" * 65537)
        with self.assertRaisesRegex(NetworkRuntimeError, "input budget"):
            aggregate_network_events(self.logs)

    def test_aggregation_consumes_the_finalization_budget(self):
        owner = self.owner(max_log_bytes=4096)
        source = self.logs / "network_host"
        source.mkdir()
        token = _CURRENT.set(owner.client())
        try:
            network_write(source / "network_events.jsonl", b'{"event":"data"}\n')
        finally:
            _CURRENT.reset(token)
        before = owner.snapshot()["budget_usage"]["log_bytes_reserved"]
        aggregate_network_events(self.logs, runtime=owner)
        self.assertGreater(owner.snapshot()["budget_usage"]["log_bytes_reserved"], before)

    def test_failed_cleanup_retains_process_for_retry(self):
        backend = self.backend()
        class RetryProcess(FakeProcess):
            fail = True
            def wait(self, timeout=None):
                if self.fail:
                    raise OSError("injected wait failure")
                return 0
        process = RetryProcess(["owned-responder"])
        backend.processes = [process]
        with self.assertRaises(ControlledNetworkError):
            backend.cleanup(finalize_logs=False)
        self.assertEqual(backend.processes, [process])
        self.assertFalse(backend._cleaned)
        process.fail = False
        backend.cleanup(finalize_logs=False)
        self.assertTrue(backend._cleaned)
        self.assertEqual(backend.processes, [])

    def test_unowned_topology_is_never_deleted(self):
        backend = self.backend()
        from tests.test_controlled_network_cleanup_hotfix import ControlledNetworkCleanupHotfixTests
        backend._cleanup_topology(ControlledNetworkCleanupHotfixTests.plan(), ignore_errors=False)
        self.assertEqual(backend.executor.commands, [])

    @patch("taintforge_env.controlled_network_backend.shutil.which", return_value="/usr/bin/tool")
    def test_namespace_creation_failure_does_not_delete_an_existing_namespace(self, _which):
        backend = self.backend()
        original = backend.executor.run
        def run(command, **kwargs):
            if list(command)[2:5] == ["ip", "netns", "add"]:
                backend.executor.commands.append(list(command))
                raise RuntimeError("namespace already exists")
            return original(command, **kwargs)
        backend.executor.run = run
        with self.assertRaises(ControlledNetworkError):
            backend.setup()
        self.assertFalse(any(command[2:5] in (["ip", "netns", "del"], ["ip", "link", "del"])
                             for command in backend.executor.commands))

    def test_global_shutdown_deadline_escalates_two_real_processes(self):
        owner = self.owner(shutdown_timeout_ms=500)
        backend = self.backend()
        backend.runtime = owner
        for index in range(2):
            ready = self.root / f"ready-{index}"
            code = "import signal,time;from pathlib import Path;signal.signal(signal.SIGTERM,signal.SIG_IGN);Path(" + repr(str(ready)) + ").write_text('ready');time.sleep(60)"
            process = CapturedNetworkProcess([sys.executable, "-c", code], cwd=PROJECT,
                stdout_path=self.logs / f"out-{index}", stderr_path=self.logs / f"err-{index}", runtime=owner)
            self.processes.append(process)
            deadline = time.monotonic() + 2
            while not ready.exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
        backend.processes = list(self.processes)
        started = time.monotonic()
        backend._stop_services()
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(backend.processes, [])
        self.assertTrue(all(process.poll() is not None for process in self.processes))

    def test_both_output_logs_are_reserved_before_the_responder_starts(self):
        owner = self.owner()
        stdout, stderr = self.logs / "out", self.logs / "err"
        popen = subprocess.Popen

        def checked_launch(*args, **kwargs):
            self.assertEqual(owner.snapshot()["budget_usage"]["log_files"], 2)
            self.assertEqual((stdout.read_bytes(), stderr.read_bytes()), (b"", b""))
            return popen(*args, **kwargs)

        with patch("taintforge_env.network_process.subprocess.Popen", side_effect=checked_launch):
            process = CapturedNetworkProcess(
                [sys.executable, "-c", "import os; os.write(1, b'out'); os.write(2, b'err')"],
                cwd=PROJECT, stdout_path=stdout, stderr_path=stderr, runtime=owner)
        self.processes.append(process)
        self.assertEqual(process.wait(timeout=3), 0)
        self.assertEqual((stdout.read_bytes(), stderr.read_bytes()), (b"out", b"err"))
        status = owner.close()
        self.assertTrue(status["evidence_complete"])
        self.assertEqual(status["budget_usage"]["producer_log_bytes"], 6)
        self.assertNotIn("service_output_error", json.loads((self.root / OWNER_DIAGNOSTIC_FILE).read_text()))

    def test_stderr_open_failure_releases_stdout_before_any_child_is_started(self):
        owner = self.owner()
        stderr = self.logs / "err"
        stderr.mkdir()
        with patch("taintforge_env.network_process.subprocess.Popen") as launch:
            with self.assertRaisesRegex(NetworkRuntimeError, "network_service_output_failed"):
                CapturedNetworkProcess([sys.executable], cwd=PROJECT, stdout_path=self.logs / "out",
                                       stderr_path=stderr, runtime=owner)
        launch.assert_not_called()
        self.assert_output_fds_closed()
        status = owner.close()
        self.assertEqual(status["termination_reason"], "network_log_open_failed")
        self.assertEqual(status["cleanup_status"], "cleaned")
        detail = json.loads((self.root / OWNER_DIAGNOSTIC_FILE).read_text())["service_output_error"]
        self.assertEqual((detail["stream"], detail["stage"], detail["log"], detail["errno"]),
                         ("stderr", "open", "err", errno.EISDIR))

    def test_locked_ledger_keeps_the_first_output_error_even_if_fail_cannot_write(self):
        owner = self.owner()
        with patch("taintforge_env.network_process.subprocess.Popen") as launch, ledger_lock(owner.directory):
            with self.assertRaisesRegex(NetworkRuntimeError, "network_service_output_failed"):
                CapturedNetworkProcess([sys.executable], cwd=PROJECT, stdout_path=self.logs / "out",
                                       stderr_path=self.logs / "err", runtime=owner)
            self.assertEqual(owner.snapshot()["termination_reason"], "network_service_output_failed")
        launch.assert_not_called()
        status = owner.close()
        self.assertFalse(status["evidence_complete"])
        self.assertEqual(status["termination_reason"], "network_service_output_failed")
        self.assertEqual(status["remaining_resources_total"], 0)
        detail = json.loads((self.root / OWNER_DIAGNOSTIC_FILE).read_text())["service_output_error"]
        self.assertEqual((detail["stream"], detail["stage"], detail["operation"], detail["check"]),
                         ("stdout", "open", "log", "ledger_lock_timeout"))
        self.assertGreaterEqual(detail["wait_seconds"], detail["timeout_seconds"])

    def test_launch_failure_closes_both_output_logs_and_joins_readers(self):
        owner = self.owner()
        threads = set(threading.enumerate())
        with self.assertRaises(FileNotFoundError):
            CapturedNetworkProcess([str(self.root / "missing")], cwd=PROJECT,
                                   stdout_path=self.logs / "out", stderr_path=self.logs / "err", runtime=owner)
        self.assertTrue((self.logs / "out").is_file() and (self.logs / "err").is_file())
        self.assert_output_fds_closed()
        self.assertEqual(set(threading.enumerate()), threads)

    def test_reader_start_failure_closes_both_logs_before_launch(self):
        owner = self.owner()
        original = threading.Thread.start
        started = []

        def start(thread):
            if started:
                raise RuntimeError("reader unavailable")
            original(thread)
            started.append(thread)

        with patch("taintforge_env.network_process.subprocess.Popen") as launch, \
             patch.object(threading.Thread, "start", new=start):
            with self.assertRaisesRegex(RuntimeError, "reader unavailable"):
                CapturedNetworkProcess([sys.executable], cwd=PROJECT, stdout_path=self.logs / "out",
                                       stderr_path=self.logs / "err", runtime=owner)
        launch.assert_not_called()
        self.assertEqual(len(started), 1)
        self.assertFalse(started[0].is_alive())
        self.assert_output_fds_closed()

    def test_failed_pipe_read_is_distinguished_from_a_log_write(self):
        owner = self.owner()
        popen = subprocess.Popen

        def launch_with_unreadable_stdout(*args, **kwargs):
            child = popen(*args, **kwargs)
            child.stdout.close()
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            child.stdout = os.fdopen(write_fd, "rb")
            return child

        with patch("taintforge_env.network_process.subprocess.Popen", side_effect=launch_with_unreadable_stdout):
            process = CapturedNetworkProcess([sys.executable, "-c", "pass"], cwd=PROJECT,
                stdout_path=self.logs / "out", stderr_path=self.logs / "err", runtime=owner)
        self.processes.append(process)
        self.assertEqual(process.wait(timeout=3), 0)
        self.assertFalse(owner.close()["evidence_complete"])
        detail = json.loads((self.root / OWNER_DIAGNOSTIC_FILE).read_text())["service_output_error"]
        self.assertEqual((detail["stream"], detail["stage"], detail["errno"]), ("stdout", "read", errno.EBADF))

    def test_write_failure_keeps_draining_and_preserves_only_the_first_cause(self):
        owner = self.owner()
        with patch.object(NetworkFile, "write", side_effect=OSError(errno.ENOSPC, "private text")):
            process = CapturedNetworkProcess(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * (1024 * 1024))"],
                cwd=PROJECT, stdout_path=self.logs / "out", stderr_path=self.logs / "err", runtime=owner)
            self.processes.append(process)
            self.assertEqual(process.wait(timeout=3), 0)
        owner.service_output_failed("stderr", self.logs / "err", "close", OSError(errno.EBADF, "later"))
        status = owner.close()
        self.assertFalse(status["evidence_complete"])
        detail = json.loads((self.root / OWNER_DIAGNOSTIC_FILE).read_text())["service_output_error"]
        self.assertEqual((detail["stream"], detail["stage"], detail["errno"]), ("stdout", "write", errno.ENOSPC))
        self.assertNotIn("private text", json.dumps(detail))

    def test_responder_stdout_cannot_exceed_the_shared_log_budget(self):
        owner = self.owner(max_log_bytes=4096)
        process = CapturedNetworkProcess([sys.executable, "-c", "import sys,time;sys.stdout.write('x'*100000);sys.stdout.flush();time.sleep(60)"],
            cwd=PROJECT, stdout_path=self.logs / "out", stderr_path=self.logs / "err", runtime=owner)
        self.processes.append(process)
        deadline = time.monotonic() + 3
        while owner.snapshot()["termination_reason"] is None:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        process.kill()
        process.wait(timeout=2)
        self.assertLessEqual(sum(path.stat().st_size for path in self.logs.iterdir()), owner.producer_limit)
        self.assertEqual(owner.snapshot()["termination_reason"], "network_log_budget_exceeded")

    def test_guard_stops_its_real_child_when_owner_is_lost(self):
        control = self.root / "external-control"
        owner_code = "from taintforge_env.network_runtime import NetworkRuntimeOwner,NetworkRuntimeLimits;import time;from pathlib import Path;o=NetworkRuntimeOwner(" + repr(str(control)) + "," + repr(str(self.logs)) + ",attempt_id='lost',limits=NetworkRuntimeLimits(shutdown_timeout_ms=500));time.sleep(60)"
        owner = subprocess.Popen([sys.executable, "-c", owner_code], cwd=PROJECT,
                                 env={**os.environ, "PYTHONPATH": str(PROJECT)})
        ready = self.root / "guest-ready"
        result = self.root / "guard.json"
        guard = None
        try:
            deadline = time.monotonic() + 3
            while not (control / "client.json").exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            guest = "from pathlib import Path;import time;Path(" + repr(str(ready)) + ").write_text('ready');time.sleep(60)"
            guard = subprocess.Popen([sys.executable, str(PROJECT / "scripts/run_network_guard.py"),
                "--runtime", str(control / "client.json"), "--result", str(result), "--",
                sys.executable, "-c", guest], cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT)})
            while not ready.exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            owner.kill()
            owner.wait(timeout=2)
            self.assertNotEqual(guard.wait(timeout=3), 0)
            value = json.loads(result.read_text())
            self.assertTrue(value["guest_process_stopped"])
            self.assertEqual(value["termination_reason"], "network_runtime_owner_lost")
        finally:
            if owner.poll() is None:
                owner.kill()
                owner.wait(timeout=2)
            if guard is not None and guard.poll() is None:
                guard.terminate()
                guard.wait(timeout=3)


class RepeatedNetworkAttemptsTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_hundred_attempts_release_fds_tasks_listeners_and_threads(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline = len(os.listdir("/proc/self/fd"))
            for index in range(100):
                owner = NetworkRuntimeOwner(root / f"control-{index}", root / f"logs-{index}", attempt_id=str(index))
                token = _CURRENT.set(owner.client())
                async def echo(reader, writer):
                    writer.write(await reader.read(4))
                    await writer.drain()
                listener = await start_server(echo, "127.0.0.1", 0)
                reader, writer = await asyncio.open_connection("127.0.0.1", listener.sockets[0].getsockname()[1])
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await reader.read(), b"ping")
                writer.close()
                await writer.wait_closed()
                listener.close()
                await listener.wait_closed()
                _CURRENT.reset(token)
                status = owner.close()
                self.assertEqual(status["cleanup_status"], "cleaned")
                self.assertEqual(status["budget_usage"]["active_jobs"], 0)
                self.assertEqual(status["ready_listeners"], 0)
                self.assertFalse(owner.thread.is_alive())
            await asyncio.sleep(0)
            gc.collect()
            self.assertEqual(len(os.listdir("/proc/self/fd")), baseline)


if __name__ == "__main__":
    unittest.main()
