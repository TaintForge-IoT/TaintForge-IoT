from copy import deepcopy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from experiments.outer_vm.linux import build_image
from scripts import check_outer_linux as vm, run_network_capsule_e2e as net6


class PluginBuildTests(unittest.TestCase):
    def test_partial_host_build_is_discarded_before_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            root = out / "tree"
            runtime = root / "opt/tf-runtime"

            def partial_build(argv, *, stdout, stderr):
                self.assertIn(build_image.HERE / "build_chroot.sh", argv)
                self.assertEqual(stderr, subprocess.STDOUT)
                runtime.mkdir(parents=True)
                (runtime / "libtaintforge_ir.so").write_bytes(b"partial")
                print("host build diagnostic", file=stdout)
                return subprocess.CompletedProcess(argv, 1)

            with patch.object(build_image.subprocess, "run", side_effect=partial_build):
                self.assertEqual(build_image.prepare_plugins(root, out), ("inside_each_guest", 1))
            self.assertFalse(runtime.exists())
            self.assertIn("host build diagnostic", (out / "plugin-build.log").read_text())

    def test_missing_unshare_uses_guest_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch.object(build_image.subprocess, "run", side_effect=FileNotFoundError("unshare")):
                self.assertEqual(build_image.prepare_plugins(out / "tree", out), ("inside_each_guest", None))
            self.assertIn("unshare", (out / "plugin-build.log").read_text())

    def test_successful_host_build_preserves_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            root = out / "tree"
            runtime = root / "opt/tf-runtime"
            runtime.mkdir(parents=True)
            plugin = runtime / "libtaintforge_ir.so"
            plugin.write_bytes(b"compiled")
            with patch.object(build_image.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
                self.assertEqual(build_image.prepare_plugins(root, out), ("during_image_build", 0))
            self.assertEqual(plugin.read_bytes(), b"compiled")


class LinuxCapsuleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        flags = dict.fromkeys(("phase1_executed", "capsule_executed", "namespace_executed"), True)
        attempt = dict(flags, phase1_retired=True, goal_reached=True, namespace_removed=True,
                       veth_removed=True, capsule_tree_empty=True, observer={"status": "correlated"},
                       network_cleanup="cleaned", termination_reason=None, input_sha256=vm.FIXTURE_SHA256,
                       attempt_id="attempt", lifecycle_attempt="40764daeb30046f8a5a96c69c9274007")
        case = dict(case="tcp", status="passed", guest_executions=1, attempts=[attempt],
                    store_unchanged=True, resume_blocked=False)
        native = dict(flags, scope="native_phase1_retirement_capsule_network", status="passed",
                      guest_executions=1, qemu_launch_attempts=1, runtime_sha256={"qemu": "abc"},
                      plugin_api=6, cases=[case])
        self.guest = dict(status="completed", arch="x86_64", nonce="unique", fresh_work_directory=True,
                          interfaces_before=["lo"], interfaces_after=["lo"], shared_mounts_before=[], shared_mounts_after=[],
                          returncode=0, inner_qemu_exit=0,
                          stdout_hex=vm.STDOUT.hex(), kernel="linux", boot_id="cecd4d88823d4bfebdae53006732939e",
                          fixture_build={"definitions": {"NET6_PORT": 4444}, "binary_sha256": vm.FIXTURE_SHA256},
                          fixture_sha256=vm.FIXTURE_SHA256, runtime_sha256=native["runtime_sha256"], native=native)

    def test_exact_application_output_and_native_attempt(self):
        self.assertEqual(vm.validate_guest(self.guest, "unique", vm.STDOUT)["fixture_sha256"], vm.FIXTURE_SHA256)
        for stdout in (b"", b"prefix NET6_OK\n", b"NET6_OK\nNET6_OK\n", b"NET6_OK"):
            with self.subTest(stdout=stdout), self.assertRaises(ValueError):
                vm.validate_guest(self.guest, "unique", stdout)
        changes = (("nonce", "old"), ("returncode", 1), ("inner_qemu_exit", -9), ("fresh_work_directory", False),
                   ("interfaces_after", ["lo", "eth0"]), ("shared_mounts_before", ["virtiofs"]),
                   ("fixture_sha256", "0" * 64))
        for key, value in changes:
            with self.subTest(key=key), self.assertRaises(ValueError):
                vm.validate_guest(self.guest | {key: value}, "unique", vm.STDOUT)
        for key, value in (("phase1_retired", False), ("observer", {"status": "incomplete"}),
                           ("veth_removed", False), ("goal_reached", False)):
            data = deepcopy(self.guest)
            data["native"]["cases"][0]["attempts"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                vm.validate_guest(data, "unique", vm.STDOUT)

    def test_repeat_accepts_stable_contract_but_rejects_reused_lifecycle(self):
        first = vm.validate_guest(self.guest, "unique", vm.STDOUT) | {"status": "passed"}
        second = first | {"boot_id": "092085e35f884a0aaafb42569d5bcc63",
                          "lifecycle_attempt": "9caa4de37f374b38926dd127c65e814f"}
        vm.validate_repeat([first, second], first["runtime_sha256"])
        for key in ("boot_id", "lifecycle_attempt"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                vm.validate_repeat([first, second | {key: first[key]}], first["runtime_sha256"])

    def test_fixed_port_is_passed_to_the_native_fixture_builder(self):
        with patch.object(net6, "build_guest", side_effect=RuntimeError("captured")) as build:
            with self.assertRaisesRegex(RuntimeError, "captured"):
                net6.run_case(self.root / "tcp", "tcp", None, None, None, tcp_port=4444)
        self.assertEqual(build.call_args.kwargs["port"], 4444)
        self.assertEqual(build.call_args.kwargs["success_grace_ms"], net6.SUCCESS_OBSERVATION_GRACE_MS)

    def test_pci_network_device_behind_bridge(self):
        nic = {"class_info": {"class": 0x0200}, "qdev_id": "unplugged-nic"}
        self.assertEqual(vm.pci_network([{"class_info": {"class": 0x0604},
                                         "pci_bridge": {"devices": [nic]}}]), ["unplugged-nic"])

    def test_private_disk_removed_after_boot_error(self):
        disk = self.root / "base.raw"
        disk.write_bytes(b"clean")
        row = {"case": "first"}

        def fail(row, destination, temporary, image, qemu, accel):
            self.assertNotEqual(temporary, disk)
            temporary.write_bytes(b"guest write")
            raise TimeoutError("deadline")

        with patch.object(vm, "boot", side_effect=fail), self.assertRaises(TimeoutError):
            vm.run_case(row, self.root, self.root, "qemu", "tcg", vm.sha(disk))
        self.assertTrue(row["private_disk_removed"])
        self.assertEqual(disk.read_bytes(), b"clean")
        self.assertEqual(list(self.root.glob("disk-*")), [])

    def test_rebuilt_capture_has_canonical_parent_without_following_output_link(self):
        (self.root / "sub").mkdir()
        out = self.root / "sub" / ".." / "result"
        with patch.object(vm, "check_run") as check:
            def guard(path, report, execute):
                execute(report, path / "image", None)
            with patch.object(vm, "guarded", side_effect=guard):
                vm.run(out, "tcg", self.root, "rebuilt-fork-file")
            self.assertEqual(check.call_args.args[1], self.root.resolve() / "result")
        target = self.root / "absent"
        out.symlink_to(target)
        with self.assertRaises(FileExistsError):
            vm.run(out, "tcg", self.root, "rebuilt-fork-file")
        self.assertFalse(target.exists())

    def test_missing_kvm_preserves_preflight_and_old_results(self):
        out = self.root / "result"
        with patch.object(vm, "open", create=True, side_effect=PermissionError("no KVM")), patch.object(vm, "build") as build:
            data = vm.run(out, "kvm", self.root)
            build.assert_not_called()
        self.assertEqual((data["status"], data["runs"], data["kvm_verified"]), ("blocked", [], False))
        with self.assertRaises(FileExistsError):
            vm.run(out, "kvm", self.root)
        self.assertEqual(json.loads((out / "report.json").read_text()), data)
