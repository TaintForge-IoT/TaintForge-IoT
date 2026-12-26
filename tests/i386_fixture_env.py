"""Give the static i386 regression guests a repeatable process layout."""
import os
from pathlib import Path

# Static glibc still allocates loader state. Preserve the original BusyBox
# buffer alignment: rev chooses a different SSE path at a cache-line split.
# This is a guest environment string only. No directory needs to be created.
CLI_LAYOUT = '/taintforge/fixed-layout/guest-runtime/gnu-linux/i386/lib/i386-linux-gnu'


def fixture_launch(elf, directory, *, busybox=False):
    """Return the relative ELF name, QEMU arguments and host process environment.

    Use a private working directory for one fixture. This intentionally resets
    guest envp and argv[0] and is only suitable for the fixed static test corpus.
    """
    name = 'busybox' if busybox else 'guest'
    path = Path(elf).resolve(strict=True)
    link = Path(directory) / name
    if not link.is_symlink():
        link.symlink_to(path)
    if link.resolve(strict=True) != path:
        raise ValueError('unexpected guest link')
    env = {'LC_ALL': 'C'}
    # Host QEMU and the host plugin may need local shared libraries. Keep
    # those search paths out of the guest's initial stack.
    if os.environ.get('LD_LIBRARY_PATH'):
        env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
    args = ['-E', 'LD_LIBRARY_PATH=' + CLI_LAYOUT] if busybox else ['-U', 'LD_LIBRARY_PATH']
    return './' + name, args, env
