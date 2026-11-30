# Disposable outer VM probe

Run the fixed BIOS guest from the repository root on Linux/x86 with GNU binutils, QEMU system emulation, and read/write access to /dev/kvm.

GNU `as` assembles the fixture. GNU `ld` resolves its addresses at 0x7c00, and `objcopy --only-section=.text` writes the 512-byte boot sector. Its SHA-256 is checked before the VM starts. The build also works when the assembler emits allocated ELF notes.

```sh
python3 -B scripts/check_outer_vm.py --accel kvm --out "$(mktemp -d)/kvm"
```

Each of the four boots gets a fresh 1 MiB raw disk. The guest checks that sector 2 is zero, writes four bytes, reads them back, and idles. The supervisor checks the whole disk independently after QEMU exits. The QEMU monitor verifies the requested accelerator, the single disk, and the absence of a network backend and host file sharing. Monitor traffic uses a private socket pair. The only guest output channel writes two fixed progress messages.

| Scenario | Evidence |
| --- | --- |
| normal | QEMU exits through its monitor and the controller reaps it. |
| guest_timeout | The idle guest reaches a real wall-clock deadline and the controller terminates QEMU. |
| controller_loss | The supervisor sends SIGKILL to the controller. The orphaned QEMU exits with SIGKILL and the supervisor reaps it. |
| cold_restart | After both abnormal exits a fresh disk boots, passes the zero-sector test, and is removed again. |

The result directory must be new. Inspect `report.json` for each exit status, disk reset and removal. Use `--accel tcg` for a software-emulated functional run. Only a successful KVM run sets `kvm_fixture_verified=true`. The probe runs the built-in BIOS program. Running TaintForge inside a Linux guest and evaluating isolation for untrusted input are separate milestones.

## NET-9 disk budget

NET-9 uses the existing native capsule and network runners. The full matrix starts at `scripts/run_network_acceptance.py --profile full`. It estimates the space needed by the first stability round from earlier capsule suites, using a minimum estimate of 1 GiB. Later rounds also consider actual free-space decreases observed in earlier rounds. The default floor is 256 MiB. Configure them with `--round-estimate-mib` and `--min-free-mib`.

In `stability/result/report.json`, `storage.rounds[].copies` records the run tree and staging tree while both exist. It includes apparent regular-file bytes, allocated file blocks, and the size of `logs/phase1/ir_runtime.jsonl` on each side. `peak_source_and_copy_bytes` is the largest sum of their allocated file blocks at a copy boundary. The filesystem-wide free-space readings are sampled at round, case, and copy boundaries. Other writers on the same filesystem can influence these readings.

NET-9 reserves 8 MiB for diagnostics. A budget stop or storage exhaustion records the stage, round and available bytes in `stability/result/storage-diagnostic.json`. Failed copies retain the original run and report any partial staged copy measured before cleanup. The runner returns status `blocked` and exit code 2. Old reports remain readable. A new full acceptance requires storage observations.
