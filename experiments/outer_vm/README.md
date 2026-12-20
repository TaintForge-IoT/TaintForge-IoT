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

The result directory must be new. Inspect `report.json` for each exit status, disk reset and removal. Use `--accel tcg` for a software-emulated functional run. Only a successful KVM run sets `kvm_fixture_verified=true`. The probe runs the built-in BIOS program. The Linux guest acceptance below exercises one fixed Phase 2 input.

## Linux guest with the NET-6 TCP capsule

From the repository root on x86-64 Arch Linux, run

```sh
python3 -B scripts/check_outer_linux.py --accel kvm
```

The command creates a new directory under `workdir/` and prints its path. It needs Python 3.11 or later, Git, read/write access to `/dev/kvm`, and the host tools from `qemu-system-x86`, `libarchive`, `e2fsprogs` (with tar import in `mke2fs`), `kmod`, `zstd`, `tar`, `util-linux` and `coreutils`. Both boots use 2304 MiB RAM and three vCPUs. Allow 8 GiB of free space for the cache, guest tree and sparse disks. Use `--accel tcg` to select software emulation explicitly. `--out` accepts a new report directory and `--cache` selects the package cache.

**Image recipe.** The host fetches the Arch Linux Archive snapshot of 2026-06-19. Every archive in `linux/packages.lock` has its repository, package name, version, filename and SHA-256. Cached files undergo the same digest check. The guest boots Linux LTS 6.18.35 with pinned SeaBIOS and the Linux boot ROM. Its userspace contains the matching kernel modules, systemd, iproute2, iptables, GNU binutils, the guest compiler, QEMU linux-user 11.0.1 and the selected project files. All VM network operations occur on guest loopback and on the namespace/veth pair created by NET-6. [Arch Linux Archive](https://archive.archlinux.org/repos/2026/06/19/)

`linux/build_image.py` extracts the packages into a private tree, runs `depmod`, and builds a small BusyBox initramfs with the virtio and ext4 drivers. It imports the tree into a sparse 6 GiB ext4 disk with guest ownership. `linux/build_plugins.sh` builds the Phase 1 plugin and the endpoint observer with the repository API 6 header. The builder first tries the guest compiler in a private, offline chroot. If that attempt fails, it keeps the diagnostic in `plugin-build.log`, removes partial plugin output and lets each guest build both plugins on its own disk before NET-6 starts. `build.json` records the build mode, host build exit status (null if the command could not start), checkout commit, source hashes, tool versions and hashes of the image files. Each `guest.json` records where the plugins were built and their actual hashes, which must agree across both boots. The guest uses util-linux 2.42.2 for NET-6 process-group cleanup. The ext4 filesystem receives a new identity on each image build.

**Two cold boots.** For each boot, QEMU starts paused with a private writable copy of the base. The host checks its full SHA-256 before launch and queries QMP for the accelerator, single raw disk, network backends, PCI network adapters and shared filesystem devices. The guest requires an unused work directory, only `lo` in its initial network namespace, and no shared filesystem mounts before and after the test. Its service runs `scripts.run_network_capsule_e2e --case tcp --tcp-port 4444`. Fixing the port pins the i386 ELF compiled by the original acceptance to SHA-256 `8628f715831b9ae4cb0f51b93128659bb745ceabd4311739e2f562233476a2eb`. The client checks `READY\n`, `OK\n` and `interval=30\n` in order, then writes `NET6_OK\n`.

**Results.** Each run must produce one observed Phase 1 execution, verified retirement, one correlated network attempt, a clean capsule process tree and a removed namespace/veth. The host waits for a guest-initiated poweroff and reaps QEMU. It reads the native receipt and exact stdout from ext4 with read-only `debugfs`, then removes the disk. `first/` and `cold_restart/` retain `guest.json`, `fixture.stdout`, the external QEMU command, stderr and boot console. The top-level `report.json` binds each receipt to a fresh boot nonce and verifies different kernel boot IDs and capsule lifecycle nonces, the same ELF, matching initial disk digests, and the unchanged base. Both boots must pass for exit code 0. A KVM preflight failure returns 2. A failed boot or build returns 1.

## Linux recovery and three-phase acceptance

Run the following command from the repository root on x86-64 Arch Linux.

```sh
python3 -B scripts/check_outer_linux.py --accel kvm --profile lifecycle
```

The runner boots five private copies of one immutable ext4 image in order. Each boot has three vCPUs, one writable virtio disk, a serial console, no network adapter and no host directory shares. The pipeline guest gets 4 GiB RAM. Each other guest gets 2304 MiB. Allow about 12 GiB free for the build, cache and disposable disks. The guest has no external package downloads. The host can reuse a verified cache via `--cache`.

| Boot | What must happen |
| --- | --- |
| `guest_timeout` | Linux records its boot ID and host nonce on disk, syncs, announces readiness over serial and triggers a SysRq kernel panic with automatic restart disabled. After observing the panic, the supervisor arms the controller's one-second host watchdog. The controller terminates QEMU and waits for it, escalating to SIGKILL if needed. |
| `first` | A new disk and boot ID run the existing internal TCP responder and client. The host reads the client's exact `NET6_OK\n` from ext4 after guest poweroff. |
| `controller_loss` | Once Linux announces readiness, the supervisor sends SIGKILL to the actual controller via its pidfd. The kernel's parent-death signal kills QEMU. The supervisor adopts QEMU as a subreaper and checks both exit statuses with waitpid. |
| `cold_restart` | Another fresh disk repeats the original TCP acceptance, checks cleanup of the inner capsule and powers off cleanly. |
| `pipeline` | The existing `scripts.verify_afl_phase2_e2e` builds one fixed harmless i386 ELF, runs Phase 1 once and verifies its retirement. AFL++ drives the warm checkpoint and the existing Phase 2 analysis handles each child. |

The file-input pipeline fixture is `experiments/afl_file/guest.S`, SHA-256 of the resulting stripped ELF `3a184c787b92cb468c96a3209f8387a89b3f8956de2178a72940828f60087710`. The two recovery boots use the TCP fixture documented above. For the pipeline, the host checks the ELF bytes and the campaign's executable hash, the number of submitted and finished child cases, a Phase 2 result during AFL execution, growth of the seed queue, actual AFL statistics and successful service cleanup.

The extra Arch inputs are pinned in `linux/pipeline.lock`. The builder verifies the SHA-256 of upstream QEMU 11.0.1, applies the project's warm ABI patch and builds the i386 linux-user target with downloads disabled. It installs the pinned AFL++ executable from the Arch package. If the private build chroot is unavailable, the pipeline service builds warm QEMU on its own disk from the verified archive. The mode and selected binaries' hashes appear in `build.json` and the guest receipt. The lifecycle and recovery profiles use these extra inputs.

Each scenario records its initial disk hash, kernel boot ID, QMP device inventory, QEMU's exit status, who reaped it, and removal of the writable disk and its directory. Fault runs retain the disk and serial markers in `fault.json` and `console.log`. The pipeline run exports `acceptance.json`, `campaign.json` and AFL's `fuzzer_stats`. Open the top-level `report.json` for the overall verdict. A successful KVM run sets `kvm_verified=true`. Software-mode lifecycle runs use an instruction-counted guest clock for guest-side time limits. Host watchdogs use real monotonic time on both accelerators.

The three-phase acceptance covers the bundled file-input ELF in the AFL profile. The controller-loss case keeps the supervisor alive to observe QEMU's exit.

## Linux supervisor recovery

Run the five lifecycle cases, then kill the VM supervisor and boot the TCP fixture again from the same reference image.

```sh
tf_out="$(mktemp -d)/kvm"
python3 -B scripts/check_outer_linux.py --profile recovery --accel kvm --out "$tf_out"
```

All Linux profiles register a private workspace in `outer-run.json` before building the image. A separate host process (the guardian) holds an exclusive lock on the result directory and runs the VM supervisor as its child. It uses Linux child subreaping and `waitpid` to collect orphaned descendants. Loss of the command-line process closes a private socket and triggers the same cleanup. A surviving build helper is terminated only after it becomes the guardian's direct child. The guardian records that the tree has exited before removing the registered workspace. The package cache and the permanent report are outside that workspace.

| Case | Required observations |
| --- | --- |
| `supervisor_loss` | Linux syncs the fault record and announces the current nonce and boot ID over serial. The guardian sends SIGKILL to the supervisor by pidfd and collects actual exit statuses of the supervisor, controller and QEMU. The fault must need no further signals. The disk record must match serial. The interrupted run and removal of its disk and directory are recorded in `supervisor_loss/interrupted.json`. |
| `recovery_tcp` | A new writable disk starts with the reference SHA-256. A distinct kernel boot ID, exact `NET6_OK\n`, clean guest poweroff, QEMU exit zero and disk removal are required. |

The expected interruption appears as `status=interrupted` in the nested report. The outer acceptance records `passed` after verifying that interruption and the following TCP run. On TCG it retains `kvm_verified=false`.

To finish or verify cleanup of a known result directory, run the following in the same shell.

```sh
python3 -B scripts/check_outer_linux.py --recover "$tf_out"
```

Recovery reads the original journal and checks the directory owner, inode and run ID. A repeated call returns the saved report. An active run keeps its lock. If the guardian itself disappears before recording that all children exited, same-boot recovery retains the workspace and reports the missing evidence. A subsequent host boot permits cleanup with the recorded reason `host_restarted`. The KVM profile exercises process loss on a running host. Result directories created by older versions have no recovery journal.

A refused fork records `guardian_start_failed` or `supervisor_start_failed` and closes the run before the VM starts. After collecting all child processes, the guardian syncs a `reaped` journal record before reading the workload result. If the result is unreadable or the guardian disappears at this point, cleanup can finish on the same host boot. The recovered report records `failed` with reason `result_unavailable`, the observed supervisor exit status and the last available host checkpoint. During fault evidence collection the journal returns to `active` until the host disk reader and its children exit. A successful `--recover` exit code reports completion of cleanup.

## Child-owned file repair inside Linux

`python3 -B scripts/check_outer_linux.py --profile fork-file --accel kvm` boots the pinned offline x86-64 guest twice. Each boot starts with a private copy of the clean image and runs the same static i386 child-writer fixture. The child consumes `PING`, receives `ENOENT` on a read-only open of `/etc/device.conf` and exits with status 10. The unified pipeline pauses after this attempt. A separate `resume` applies the operator-supplied four bytes `blue`. The child reads through EOF, writes `PING:blue\n` and exits with status 0.

Each boot also runs one independent control. The first uses a parent that writes the expected bytes and verifies the child goal stays false. The second saves the real child trace, withholds its final kernel exit record in the control's second attempt, and requires an incomplete outcome. The positive sessions retain their complete evidence.

The host reads the claims, finalized plan, application receipt, ELF, file contents, Phase 1 events, per-PID traces and stdout from each powered-off disk. It reconstructs both process outcomes using the original descriptor paths, which include the boot nonce. Inspect `report.json` for `positive.attempts` and `control.attempts`. The original reports and traces are under `first/{positive,control}/` and `cold_restart/{positive,control}/`. The tracer package is pinned in `strace.lock`. Use `--accel tcg` to run the same acceptance with software emulation.

## Rebuilt ELF and child-owned file repair

`python3 -B scripts/check_outer_linux.py --profile rebuilt-fork-file --accel kvm` runs the file-repair check through the public `run --rebuilt-from` and `resume` entry points. Use `--accel tcg` for software emulation. The host requirements and package cache are the same as for the Linux guest above. This profile also installs UPX 5.2.0 from `linux/upx.lock` inside the offline guest.

On each fresh boot the guest builds a fixed i386 test program, packs it with UPX and removes the build's plain ELF. Phase 1 captures the packed program, produces `rebuilt.elf` and compares packed and rebuilt output twice each with `--identity`. This comparison prints `fork-file-v1`. Phase 2 starts the rebuilt ELF with no extra argument. Its child reads `PING`, observes the missing `/etc/device.conf`, and the session pauses. On resume the child reads the supplied four bytes `blue` and writes `PING:blue\n`. The two invocations use different attempt directories.

The host rereads the capture and command records from the powered-off disk and reconstructs the ELF from the saved dump. It compares those bytes with the archive, the executable retained by the session, and the executable in each attempt's rootfs. Both boots must produce the same packed and rebuilt hashes and distinct capture sessions. Each boot also rejects a one-byte change in the rebuilt ELF before the unified CLI publishes a session. The first boot checks the case where the parent writes the reply. The second withholds the child's terminal record and checks that the result is incomplete.

In `report.json`, each boot records `positive.handoff`, `positive.attempts[].executed_elf_sha256`, `control` and `damaged_import`. The extracted archives and process records are under `first/` and `cold_restart/`. To recheck the archived evidence after the VM exits, set `TF_REBUILT_FORK_VM_RESULT` to the result directory and run `python3 -B -m unittest -v tests.test_outer_rebuilt_fork_file`. The profile covers this fixed static i386 fixture.

## NET-9 disk budget

NET-9 uses the existing native capsule and network runners. The full matrix starts at `scripts/run_network_acceptance.py --profile full`. It estimates the space needed by the first stability round from earlier capsule suites, using a minimum estimate of 1 GiB. Later rounds also consider actual free-space decreases observed in earlier rounds. The default floor is 256 MiB. Configure them with `--round-estimate-mib` and `--min-free-mib`.

In `stability/result/report.json`, `storage.rounds[].copies` records the run tree and staging tree while both exist. It includes apparent regular-file bytes, allocated file blocks, and the size of `logs/phase1/ir_runtime.jsonl` on each side. `peak_source_and_copy_bytes` is the largest sum of their allocated file blocks at a copy boundary. The filesystem-wide free-space readings are sampled at round, case, and copy boundaries. Other writers on the same filesystem can influence these readings.

NET-9 reserves 8 MiB for diagnostics. A budget stop or storage exhaustion records the stage, round and available bytes in `stability/result/storage-diagnostic.json`. Failed copies retain the original run and report any partial staged copy measured before cleanup. The runner returns status `blocked` and exit code 2. Old reports remain readable. A new full acceptance requires storage observations.
