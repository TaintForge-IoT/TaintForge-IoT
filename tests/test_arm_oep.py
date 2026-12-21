"""Live ARM32 store/execute controls; provide a plugin-enabled emulator and the built plugin."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from unpacker.arm_image import run_guest


class ArmReplayLimits(unittest.TestCase):
    def test_unpacker_memfd_and_output_have_separate_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            memfd = "import os; fd=os.memfd_create('image'); os.ftruncate(fd, 1295964)"
            result = run_guest([sys.executable, "-c", memfd], {"id": "memfd"}, path / "memfd")
            self.assertEqual(result["returncode"], 0)
            self.assertFalse(result["output_limit_exceeded"])
            result = run_guest([sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes(1048577))"],
                               {"id": "large"}, path / "large")
            self.assertTrue(result["output_limit_exceeded"])


class ArmOepStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qemu = shutil.which(os.environ.get("TF_QEMU_ARM", "qemu-arm"))
        cls.plugin = os.environ.get("TF_PHASE1_PLUGIN")
        cls.assembler = shutil.which("arm-linux-gnueabi-as") or shutil.which("arm-linux-gnueabihf-as")
        cls.zig = shutil.which(os.environ.get("TF_TEST_ZIG", "zig"))
        if not cls.qemu or not cls.plugin or not (cls.assembler or cls.zig):
            raise unittest.SkipTest("set TF_QEMU_ARM and TF_PHASE1_PLUGIN and provide ARM binutils or Zig")
        cls.plugin_file = Path(cls.plugin).resolve()
        cls.plugin = str(cls.plugin_file).replace(",", ",,")

    def assemble(self, name, scenario, run):
        source = Path(__file__).with_name(name)
        if not self.assembler or (self.zig and os.environ.get("TF_TEST_ZIG")):
            subprocess.run([self.zig, "cc", "-target", "arm-linux-musleabihf", f"-DSCENARIO={scenario}",
                            "-static", "-nostdlib", "-Wl,-e,_start", str(source), "-o", "guest"],
                           cwd=run, check=True)
            return
        linker = self.assembler.removesuffix("as") + "ld"
        subprocess.run([self.assembler, "-march=armv7-a", "--defsym", f"SCENARIO={scenario}",
                        str(source), "-o", "guest.o"], cwd=run, check=True)
        subprocess.run([linker, "-s", "guest.o", "-o", "guest"], cwd=run, check=True)

    def test_packed_only_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assemble("arm_image_entry.S", 0, work)
            cases = work / "cases.json"
            cases.write_text('[{"id":"entry"}]')
            base = [sys.executable, "-m", "unpacker.unpack", str(work / "guest"), "--qemu", self.qemu,
                    "--plugin", str(self.plugin_file), "--cases", str(cases)]
            project = Path(__file__).resolve().parents[1]
            for name, extra, code in (("blind", [], 0), ("small", ["--capture-bytes", "32"], 1),
                                      ("withheld", ["--oracle", str(work / "absent.elf")], 1)):
                output = work / name
                run = subprocess.run([*base, "--output", str(output), *extra], cwd=project,
                                     capture_output=True, timeout=20)
                self.assertEqual(run.returncode, code, run.stdout + run.stderr)
                summary = json.loads((output / "summary.json").read_bytes())
                timings = summary["timings"]
                self.assertIsNone(summary["text_score"]["score"])
                marks = timings["plugin_elapsed_seconds"]
                self.assertLessEqual(marks["oep_observed"], marks["oep_selected"])
                if name == "small":
                    self.assertEqual(summary["reason"], "ARM_IMAGE_UNAVAILABLE")
                    self.assertNotIn("image_captured", marks)
                    self.assertEqual(timings["failed_stage"], "verify_capture")
                    self.assertFalse((output / "rebuilt.elf").exists())
                else:
                    replay = json.loads((output / "runs/case-000/rebuilt/0/result.json").read_bytes())
                    self.assertEqual(replay["returncode"], 42)
                    self.assertIsNotNone(timings["elf_write_seconds"])
                    self.assertIn("image_captured", marks)
                    if name == "blind":
                        self.assertAlmostEqual(sum(timings["stage_seconds"].values()), timings["total_seconds"])
                        self.assertEqual(set(timings["replay_process_seconds"]), {"packed", "rebuilt"})
                        self.assertEqual(summary["status"], "PASS_WITH_ARM32_IMAGE_AND_SELECTED_CASE_EQUIVALENCE")
                        self.assertIsNone(summary["original_program_headers_recovered"])
                        self.assertEqual(summary["compared_artifacts"], ["packed", "rebuilt"])
                        self.assertEqual(summary["guest_executions"], 4)
                        self.assertFalse(summary["original_used_as_reconstruction_input"])
                    else:
                        self.assertEqual(summary["reason"], "FileNotFoundError")

    def test_stage_handoff(self):
        cases = ("full", "partial", "same-page-data", "replaced", "failed-unmap")
        for scenario, name in enumerate(cases):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp)
                self.assemble("arm_oep_store.S", scenario, run)
                result = subprocess.run([self.qemu, "-plugin", self.plugin + ",tf-arm-oep=report.json",
                                         "./guest"], cwd=run, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 42, result.stderr)
                report = json.loads((run / "report.json").read_text())
                if scenario == 0:
                    self.assertEqual(report["status"], "selected")
                    self.assertEqual(bytes(b["value"] for b in report["entry_bytes"]), b"\x1e\xff\x2f\xe1")
                else:
                    self.assertEqual((report["status"], report["selected_oep"]), ("no_candidate", None))

    def test_thread_boundary(self):
        scenarios = ((10, "late clone", True, True), (11, "early clone", False, False),
                     (12, "rejected clone", True, False), (13, "worker exec", False, False),
                     (14, "clone at entry", False, False), (15, "worker ENOSYS", True, True))
        for scenario, name, valid, threaded in scenarios:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp)
                self.assemble("arm_image_entry.S", scenario, run)
                options = self.plugin + ",tf-arm-oep=report.json,tf-arm-image=rebuilt.elf"
                guest = subprocess.run([self.qemu, "-plugin", options, "./guest"],
                                       cwd=run, capture_output=True, timeout=10)
                self.assertEqual(guest.returncode, 42, guest.stderr)
                report = json.loads((run/"report.json").read_text())
                self.assertEqual(report["status"], "selected" if valid else "unsupported_profile")
                self.assertEqual(report["image_status"], "rebuilt" if valid else "no_selected_oep")
                self.assertEqual((run/"rebuilt.elf").exists(), valid)
                if threaded:
                    self.assertEqual(report["handoff_scope"], "before_first_thread_clone")
                    self.assertGreater(report["first_thread_clone_seq"], report["exec_seq"])
                else:
                    self.assertNotIn("first_thread_clone_seq", report)
                if valid:
                    # The payload overwrites this word immediately after the snapshot.
                    self.assertEqual((run/"rebuilt.elf").read_bytes()[-4:], b"\x5a\0\0\0")
                    replay = subprocess.run([self.qemu, "./rebuilt.elf"], cwd=run, timeout=10)
                    self.assertEqual(replay.returncode, 42)

    def test_entry_image(self):
        cases = ("rebuilt", "nonzero_bss", "unreadable_load", "image_budget", "no_selected_oep")
        for scenario, expected in enumerate(cases):
            with self.subTest(status=expected), tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp)
                self.assemble("arm_image_entry.S", scenario, run)
                opt = self.plugin + ",tf-arm-image=rebuilt.elf,tf-arm-oep=report.json"
                result = subprocess.run([self.qemu, "-plugin", opt, "./guest"], cwd=run,
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 42, result.stderr)
                report = json.loads((run / "report.json").read_text())
                self.assertEqual(report["image_status"], expected)
                self.assertEqual(report["status"], "unsupported_profile" if scenario == 4 else "selected")
                image = run / "rebuilt.elf"
                self.assertEqual(image.exists(), scenario == 0)
                if scenario:
                    continue
                data = image.read_bytes()
                self.assertEqual(int.from_bytes(data[24:28], "little"), int(report["selected_oep"], 16))
                self.assertEqual(int.from_bytes(data[-4:], "little"), 0x5a)
                self.assertEqual(report["bss_bytes"], 4)
                replay = subprocess.run([self.qemu, "./rebuilt.elf"], cwd=run, capture_output=True, timeout=10)
                self.assertEqual(replay.returncode, 42, replay.stderr)
                image.write_bytes(b"existing result")
                again = subprocess.run([self.qemu, "-plugin", opt.replace("report.json", "again.json"),
                                        "./guest"], cwd=run, capture_output=True, timeout=10)
                self.assertEqual(again.returncode, 42, again.stderr)
                self.assertEqual(json.loads((run / "again.json").read_text())["image_status"], "output_exists")
                self.assertEqual(image.read_bytes(), b"existing result")


if __name__ == "__main__":
    unittest.main()
