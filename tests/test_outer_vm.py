"""Offline checks for the observable contract of the fixed BIOS guest."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import check_outer_vm as vm


class OfflineMonitor:
    def __init__(self, disk):
        self.block = [{"inserted": {"file": str(disk), "drv": "raw", "ro": False}}]
        self.enabled = True
        self.network = ""
        self.tree = "dev: isa-debugcon"

    def run(self, name, args=None):
        if name == "query-kvm":
            return {"enabled": self.enabled}
        if name == "query-block":
            return self.block
        return {"info qtree": self.tree, "info network": self.network}[args["command-line"]]


class OuterVMTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.disk = self.root / "disk.raw"
        self.monitor = OfflineMonitor(self.disk)

    def test_guest_image_is_fixed_and_clean(self):
        data = vm.fixed_image(self.root)
        self.assertEqual(len(data), 1024 * 1024)
        self.assertEqual(data[512:], bytes(len(data) - 512))
        self.assertEqual(hashlib.sha256(data).hexdigest(), "3f23fff9e9882eb09664b11cff53c4bde801446e1423158c83276a78edd1142b")

    def test_allocated_elf_note_is_excluded_from_boot_sector(self):
        probe = Path("experiments/outer_vm/probe.S")
        local = self.root / probe
        local.parent.mkdir(parents=True)
        # A nonempty, allocated ELF note triggers the original flat-binary layout bug.
        note = '\n.pushsection .note.tf,"a",@note\n.balign 4\n.long 4,4,1\n.asciz "TFX"\n.long 7\n.popsection\n'
        local.write_text((vm.PROJECT / probe).read_text() + note)
        with patch.object(vm, "PROJECT", self.root):
            data = vm.fixed_image(self.root)
        self.assertIn(b".note.tf\0", (self.root / "probe.o").read_bytes())
        self.assertEqual(len((self.root / "boot.bin").read_bytes()), 512)
        self.assertEqual(hashlib.sha256(data[:512]).hexdigest(), vm.BOOT_SHA)

    def test_changed_byte_in_boot_section_is_rejected(self):
        probe = Path("experiments/outer_vm/probe.S")
        local = self.root / probe
        local.parent.mkdir(parents=True)
        source = (vm.PROJECT / probe).read_text()
        self.assertIn('TF3:CLEAN', source)
        local.write_text(source.replace('TF3:CLEAN', 'TF3:DIRTY'))
        with patch.object(vm, "PROJECT", self.root), self.assertRaisesRegex(ValueError, "boot sector SHA-256"):
            vm.fixed_image(self.root)

    def test_qmp_must_match_requested_accelerator(self):
        vm.inspect_machine(self.monitor, "kvm", self.disk)
        self.monitor.enabled = False
        with self.assertRaisesRegex(ValueError, "accelerator"):
            vm.inspect_machine(self.monitor, "kvm", self.disk)
        self.assertFalse(vm.inspect_machine(self.monitor, "tcg", self.disk)["kvm_enabled"])

    def test_disk_must_be_the_one_private_writable_raw_device(self):
        baseline = deepcopy(self.monitor.block)
        for change in ({"file": "/different.raw"}, {"drv": "qcow2"}, {"ro": True}, {"backing_file": "base.raw"}):
            with self.subTest(change=change):
                self.monitor.block = deepcopy(baseline)
                self.monitor.block[0]["inserted"].update(change)
                with self.assertRaisesRegex(ValueError, "storage"):
                    vm.inspect_machine(self.monitor, "kvm", self.disk)
        self.monitor.block = baseline * 2
        with self.assertRaisesRegex(ValueError, "storage"):
            vm.inspect_machine(self.monitor, "kvm", self.disk)

    def test_network_or_host_file_sharing_rejects_the_machine(self):
        self.monitor.network = "user.0"
        with self.assertRaisesRegex(ValueError, "network"):
            vm.inspect_machine(self.monitor, "kvm", self.disk)
        self.monitor.network = ""
        for device in ("virtio-9p-pci", "vhost-user-fs-pci", "ivshmem", "vfio-pci"):
            self.monitor.tree = "isa-debugcon\n" + device
            with self.subTest(device=device), self.assertRaisesRegex(ValueError, "shared"):
                vm.inspect_machine(self.monitor, "kvm", self.disk)

    def test_kvm_preflight_does_not_fall_back_or_overwrite_a_prior_result(self):
        out = self.root / "first"
        with patch.object(vm, "open", create=True, side_effect=PermissionError("KVM access denied")), \
             patch.object(vm, "scenario") as launch:
            data = vm.run(out, "kvm")
        launch.assert_not_called()
        self.assertEqual((data["status"], data["cases"], data["kvm_fixture_verified"]), ("blocked", [], False))
        saved = (out / "report.json").read_bytes()
        self.assertEqual(json.loads(saved), data)
        with self.assertRaises(FileExistsError):
            vm.run(out, "kvm")
        self.assertEqual((out / "report.json").read_bytes(), saved)


if __name__ == "__main__":
    unittest.main()
