"""Live ARM32 store/execute controls; provide a plugin-enabled emulator and the built plugin."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ArmOepStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qemu = shutil.which(os.environ.get("TF_QEMU_ARM", "qemu-arm"))
        cls.plugin = os.environ.get("TF_PHASE1_PLUGIN")
        cls.assembler = shutil.which("arm-linux-gnueabi-as") or shutil.which("arm-linux-gnueabihf-as")
        if not cls.qemu or not cls.plugin or not cls.assembler:
            raise unittest.SkipTest("set TF_QEMU_ARM and TF_PHASE1_PLUGIN and install ARM binutils")

    def test_stage_handoff(self):
        source = Path(__file__).with_name("arm_oep_store.S")
        linker = self.assembler.removesuffix("as") + "ld"
        cases = ("full", "partial", "same-page-data", "replaced", "failed-unmap")
        for scenario, name in enumerate(cases):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp)
                subprocess.run([self.assembler, "-march=armv7-a", "--defsym", f"SCENARIO={scenario}",
                                str(source), "-o", "guest.o"], cwd=run, check=True)
                subprocess.run([linker, "-s", "guest.o", "-o", "guest"], cwd=run, check=True)
                plugin = str(Path(self.plugin).resolve()).replace(",", ",,")
                result = subprocess.run([self.qemu, "-plugin", plugin + ",tf-arm-oep=report.json",
                                         "./guest"], cwd=run, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 42, result.stderr)
                report = json.loads((run / "report.json").read_text())
                if scenario == 0:
                    self.assertEqual(report["status"], "selected")
                    self.assertEqual(bytes(b["value"] for b in report["entry_bytes"]), b"\x1e\xff\x2f\xe1")
                else:
                    self.assertEqual((report["status"], report["selected_oep"]), ("no_candidate", None))


if __name__ == "__main__":
    unittest.main()
