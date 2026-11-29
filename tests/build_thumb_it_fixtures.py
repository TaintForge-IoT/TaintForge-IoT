"""Rebuild the two Thumb packet fixtures and fixed IT controls with ARM GCC and UPX."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TAG_FUNCTION = r'''static inline unsigned record_tag(unsigned type) {
    __asm__("cmp %0, #1\n\t"
            "ite eq\n\t"
            "moveq %0, #7\n\t"
            "movne.w %0, #9"
            : "+l"(type) : : "cc");
    return type;
}
'''


def build(out):
    src = ROOT / "unpacker/mvp/fixtures"
    packet = src / "packet.c"
    text = packet.read_text()
    loop = "        for (u32 j ="
    test = "if (type == 1)"
    if text.count(loop) != 1 or text.count(test) != 1:
        raise ValueError("packet.c record loop changed")
    # Only the controlled build tags each already-validated type before dispatch.
    tagged = TAG_FUNCTION + text.replace(loop, "        type = record_tag(type);\n" + loop)
    tagged = tagged.replace(test, "if (type == 7)")
    out.mkdir(parents=True, exist_ok=True)
    prefix = os.environ.get("ARM_CROSS_PREFIX", "arm-linux-gnueabihf-")
    cc = [prefix + "gcc", "-mcpu=cortex-a15", "-mthumb", "-ffreestanding", "-fno-pie",
          "-fno-pic", "-nostdlib", "-static", "-Wl,--build-id=none,-z,separate-code,-z,max-page-size=4096",
          "-I", str(src), ROOT / "tests/arm_packet_io.S"]
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "tag-fixture.c"
        source.write_text(tagged)
        for name, flags, file in (("tag", ["-O2", "-fno-if-conversion", "-fno-if-conversion2"], source),
                                  ("size", ["-Os"], packet)):
            elf = out / (name + ".thumb")
            subprocess.run([*cc, *flags, file, "-o", elf], check=True)
            subprocess.run([os.environ.get("TF_ARM_UPX", "upx"), "-o", str(elf) + ".upx", elf], check=True)
        obj = Path(tmp) / "thumb_it_controls.o"
        subprocess.run([prefix + "as", ROOT / "tests/thumb_it_controls.S", "-o", obj], check=True)
        subprocess.run([prefix + "ld", "--build-id=none", obj, "-o", out / "it-controls.thumb"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output.resolve())
