#!/usr/bin/env python3
"""Compare entry ESP and argc for one tiny i386 program at two path lengths."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

ASM = """
.text
.globl _start
_start:
    mov %esp,%ecx
    push %ecx
    mov %esp,%ecx
    mov $1,%ebx
    mov $4,%eax
    mov $8,%edx
    int $0x80
    xor %ebx,%ebx
    mov $1,%eax
    int $0x80
.section .note.GNU-stack,"",%progbits
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu-i386', type=Path, required=True)
    qemu = parser.parse_args().qemu_i386.resolve(strict=True)
    if not __debug__:
        parser.error('run without -O')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from i386_fixture_env import fixture_launch

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        elf, obj = root / 'probe', root / 'probe.o'
        subprocess.run(['as', '--32', '-o', obj, '-'], input=ASM, text=True, check=True, timeout=15)
        subprocess.run(['ld', '-m', 'elf_i386', '-o', elf, obj], check=True, timeout=15)
        long = root / ('s' * 31) / 'probe'
        long.parent.mkdir()
        long.symlink_to(elf)
        for cli in (False, True):
            seen = []
            for i, path in enumerate((elf, long)):
                folder = root / ('trial-' + str(cli) + '-' + str(i))
                folder.mkdir()
                with patch.dict(os.environ, {'TF_LAYOUT_TEST': 'x' * (1 + 80*i)}):
                    launch = fixture_launch(path, folder, busybox=cli)
                    assert launch == fixture_launch(path, folder, busybox=cli)
                guest, opts, env = launch
                assert guest == ('./busybox' if cli else './guest')
                assert 'TF_LAYOUT_TEST' not in env and env['LC_ALL'] == 'C'
                body = subprocess.check_output([qemu, *opts, '-seed', '17', guest],
                                               cwd=folder, env=env, timeout=20)
                esp, argc = struct.unpack('<II', body)
                assert argc == 1 and esp != 0
                seen.append(esp)
            assert seen[0] == seen[1]
        print('PASS i386 fixture entry ESP and argc for both guest names and two path lengths')


if __name__ == '__main__':
    main()
