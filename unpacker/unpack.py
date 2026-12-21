#!/usr/bin/env python3
"""Capture a static i386 or ARM32 sample and validate the reconstructed image.

This path uses the production candidate detector without historical milestones
or an original ELF. It does not inherit the separate reference SMT theorem.
An optional original is first read after the observed image has been rebuilt.
"""
from __future__ import annotations

import argparse
from functools import partial
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from taintforge_env.elf_runtime import ElfImage
from taintforge_env.elf_target import ElfTargetError
from unpacker import arm_image
from unpacker.phase_timing import PhaseTiming
from unpacker.text_score import text_score
from taintforge_env.phase1_runtime import Phase1Run, Phase1Runtime, Phase1RuntimeError

try:
    from .mvp import ct_elf
    from .unpack_process import UnpackError, check_expected, compare_results, run_fork_replay, run_process, save, validate_cases
except ImportError:
    from mvp import ct_elf
    from unpack_process import UnpackError, check_expected, compare_results, run_fork_replay, run_process, save, validate_cases


STATUS = 'PASS_WITH_OBSERVED_IMAGE_AND_SELECTED_CASE_EQUIVALENCE'
ARM_STATUS = 'PASS_WITH_ARM32_IMAGE_AND_SELECTED_CASE_EQUIVALENCE'
ARM_PACKED_LAYOUT_STATUS = 'PASS_WITH_ARM32_PACKED_LAYOUT_AND_SELECTED_CASE_EQUIVALENCE'
FORK_STATUS = 'PASS_WITH_PROCESS_SCOPED_IMAGE_AND_SELECTED_CASE_EQUIVALENCE'
MAX_INPUT_ELF = 16 * 1024**2
CAPTURE_EXTRAS = ('tf-capture=entry', 'tf-max-capture-bytes=67108864',
    'dse-check=off', 'ir-trace-capacity=4096', 'runtime-log=summary',
    'tf-max-dump-bytes=16777216', 'tf-max-candidates=64', 'tf-max-events=100000')
SCOPE = dict(oep_proven=False, oep_proof='NOT_ESTABLISHED', process_snapshot=False,
    protected_channel=False, universal_equivalence=False, fuzzing_ready=False,
    historical_proof_reused=False, SMT_proof_recomputed=False,
    capture_scope='tracked_program_pages',
    capture_consistency='best_effort_no_backend_safepoint',
    reconstruction_scope='Fresh static ELF with new metadata and observed RAM pages.')
ARM_SCOPE = dict(SCOPE, capture_scope='mapped_pt_loads',
    capture_consistency='single_vcpu_before_entry_instruction',
    reconstruction_scope='Static ARM32 ELF built from mapped program headers and observed load bytes.')


def require(condition, reason, detail):
    if not condition:
        raise UnpackError(reason, detail)


def file_digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def regular(path, maximum, label):
    path = Path(path).expanduser().absolute()
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
            'INVALID_INPUT', label + ' must be a bounded regular file')
    return path.resolve()


def controlled_environment():
    # Private Capstone/Z3 runtime libraries may be needed by the selected plugin.
    value = os.environ.get('LD_LIBRARY_PATH')
    return {'LD_LIBRARY_PATH': value} if value else {}


def read_cases(path):
    path = regular(path, 16 * 1024**2, 'Cases JSON')
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'INVALID_CASES', 'Duplicate JSON field: ' + key)
            result[key] = value
        return result
    def nonfinite(value):
        raise UnpackError('INVALID_CASES', 'Non-finite JSON value: ' + value)
    try:
        cases = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=pairs,
                           parse_constant=nonfinite)
        return validate_cases(cases)
    except (ValueError, TypeError, RecursionError) as error:
        if isinstance(error, UnpackError):
            raise
        raise UnpackError('INVALID_CASES', str(error)) from error


def build_plugin(qemu_include, output):
    """Build the canonical production plugin and its runtime manifest."""
    require(qemu_include is not None, 'BUILD_CONFIGURATION',
            'Select the matching QEMU SDK with --qemu-include or TF_QEMU_INCLUDE')
    include = Path(qemu_include).expanduser().resolve(strict=True)
    regular(include / 'qemu-plugin.h', 1024**2, 'QEMU plugin header')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    plugin = output / 'libtaintforge_ir.so'
    source = ROOT / 'test'
    command = ['bash', str(source / 'build_group7_4c1_plugin.sh'), str(source), str(plugin)]
    environment = {**os.environ, 'TF_QEMU_INCLUDE': str(include)}
    with (output / 'build.log').open('wb') as log:
        try:
            result = subprocess.run(command, env=environment, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=300)
        except subprocess.SubprocessError as error:
            raise UnpackError('PLUGIN_BUILD_FAILED',
                              str(error) + '; inspect ' + str(output / 'build.log')) from error
    require(result.returncode == 0, 'PLUGIN_BUILD_FAILED',
            'Production plugin build failed; inspect ' + str(output / 'build.log'))
    runtime = Phase1Runtime.load(plugin)
    save(output / 'build-receipt.json', dict(schema_version=1, command=command,
        qemu_header_sha256=file_digest(include / 'qemu-plugin.h'),
        build_id=runtime.build_id, plugin_sha256=runtime.plugin_sha256,
        manifest_sha256=runtime.manifest_sha256, historical_package_used=False))
    return plugin


def _validate_stream(run, follow_fork=False):
    """Check integrity even for a process which produced no candidate."""
    verification = run.verify()
    events = run.events()
    if follow_fork:
        for event in events:
            if event['event_type'] == 'profile_lost':
                raise UnpackError('UNSUPPORTED_FORK_PROFILE', ', '.join(event['incomplete_reasons']))
        require(events[-1]['data'].get('capture_status') == verification['capture_status']
                and (verification['capture_status'] != 'not_available' or
                     not any(e['event_type'] == 'oep_candidate_selected' for e in events)),
                'INCOMPLETE_CAPTURE', 'Terminal event and capture availability disagree')
    require(verification.get('capture_status') != 'budget_exhausted',
            'CAPTURE_BUDGET_EXHAUSTED', 'Production candidate capture exhausted its byte budget')
    statuses = ('success', 'not_available') if follow_fork else ('success',)
    process_limit = 2 if follow_fork else 1
    profile = 'linux-i386-one-fork-v1' if follow_fork else 'linux-i386-single-thread-v1'
    require(verification.get('runtime_observed') is True
            and verification.get('analysis_status') in ('observed', 'partial')
            and verification.get('stream_status') in ('completed', 'partial')
            and verification.get('capture_status') in statuses,
            'INCOMPLETE_CAPTURE', 'Runtime, event stream or selected capture is incomplete')
    capabilities = events[0].get('data', {})
    require(capabilities.get('target') == 'i386' and capabilities.get('mode') == 'linux-user'
            and capabilities.get('profile') == profile
            and capabilities.get('ir_enabled') is False
            and type(capabilities.get('max_guest_processes')) is int
            and capabilities['max_guest_processes'] == process_limit
            and type(capabilities.get('max_guest_threads')) is int
            and capabilities['max_guest_threads'] == process_limit
            and (not follow_fork or (type(capabilities.get('max_threads_per_process')) is int
                                     and capabilities['max_threads_per_process'] == 1)),
            'UNSUPPORTED_PROFILE', 'Capture runtime does not match the requested i386 Linux profile')
    require(not any(e.get('event_type') in ('profile_lost', 'data_loss') for e in events),
            'INCOMPLETE_CAPTURE', 'The supported execution profile or event stream was lost')
    analyses = [e.get('data', {}) for e in events if e.get('event_type') == 'analysis_summary']
    # Disabling semantic proof/flag checks can mark analysis partial. Successful
    # page capture is still usable, provided this is not lost trace/shadow data.
    require(len(analyses) == 1 and analyses[0].get('shadow_knowledge_valid') is True
            and all(type(analyses[0].get(k)) is int and analyses[0][k] == 0
                    for k in ('trace_dropped', 'trace_incomplete', 'ir_errors', 'ir_mismatches')),
            'INCOMPLETE_CAPTURE', 'Trace/shadow integrity or analysis error checks are incomplete')
    return events, verification


def validate_capture(run, timing=None):
    events, verification = _validate_stream(run)
    report, regions = validate_candidate_image(run, events, timing=timing)
    return report, regions, verification


def private_fork_transition(fork):
    return (type(fork.get('syscall_nr')) is int and type(fork.get('clone_flags')) is int and
            ((fork['syscall_nr'] == 2 and fork['clone_flags'] == 0) or
             (fork['syscall_nr'] == 120 and (fork['clone_flags'] & ~0x01200000) == 17)))


def select_fork_capture(parent, captured_process, receipt_path, timing=None):
    parent_events, parent_check = _validate_stream(parent, follow_fork=True)
    streams = [('parent', parent, parent_events, parent_check)]
    directory = parent.directory / 'child'
    forks = [e for e in parent_events if e['event_type'] == 'process_fork']
    require(len(forks) <= 1 and (bool(forks) == directory.is_dir()) and not directory.is_symlink(),
            'INCOMPLETE_FORK', 'Child directory and parent fork record disagree')
    fork = None
    if forks:
        child = Phase1Run(parent.runtime, parent.session_id, parent.attempt_id,
                          parent.analysis_instance_id + '-child', directory)
        child_events, child_check = _validate_stream(child, follow_fork=True)
        births = [e for e in child_events if e['event_type'] == 'process_fork_child']
        fork = forks[0]['data']
        require(len(births) == 1 and births[0]['data'] == fork
                and all(type(fork.get(k)) is int and fork[k] > 0
                        for k in ('parent_pid', 'child_pid', 'fork_trace_seq'))
                and fork['parent_pid'] == captured_process['root_pid'] and fork['parent_pid'] != fork['child_pid']
                and private_fork_transition(fork)
                and fork['fork_trace_seq'] == births[0]['trace_seq'] == forks[0]['trace_seq']
                and not any(e['event_type'] == 'process_fork' for e in child_events)
                and any(e['event_type'] == 'runtime_observation' and
                        e['trace_seq'] > fork['fork_trace_seq'] for e in child_events),
                'INCOMPLETE_FORK', 'The two process streams do not identify the same fork')
        streams.append(('child', child, child_events, child_check))
    processes = {}
    for role, _, events, check in streams:
        pid = captured_process['root_pid'] if role == 'parent' else fork['child_pid']
        exits = [e['data'] for e in events if e['event_type'] == 'process_exit_requested']
        require(len(exits) == 1 and exits[0].get('pid') == pid
                and type(exits[0].get('status')) is int and 0 <= exits[0]['status'] <= 255
                and (role != 'parent' or exits[0]['status'] == captured_process['returncode']),
                'INCOMPLETE_PROCESS_EXIT', 'Missing or inconsistent guest exit in ' + role)
        processes[role] = dict(check, pid=pid, requested_exit_status=exits[0]['status'])
    receipt = dict(selected_role=None, fork=fork, capture_budget_scope='per_process',
                   entry_store_scope='observed_guest_instruction_stores',
                   cross_process_input_provenance='unverified', processes=processes)
    save(receipt_path, receipt)
    available = [s for s in streams if s[3]['capture_status'] == 'success']
    require(bool(available), 'NO_PROCESS_CAPTURE', 'No process produced a candidate-entry image')
    require(len(available) == 1, 'AMBIGUOUS_PROCESS_CAPTURE', 'Both processes produced a candidate-entry image')
    role, run, events, verification = available[0]
    report, regions = validate_candidate_image(run, events, timing=timing,
                                               origin=parent_events[0].get('monotonic_us'))
    receipt.update(selected_role=role, selected_directory=str(run.directory.relative_to(parent.directory.parent)),
                   selected_instance=run.analysis_instance_id)
    if role == 'child':
        origins = [e['data'] for e in events if e['event_type'] == 'fork_entry_stores'
                   and e['trace_seq'] == report['capture_trace_seq']
                   and e['data'].get('candidate_id') == report['capture_candidate_id']]
        require(len(origins) == 1 and origins[0].get('address') == report['capture_pc']
                and report['capture_trace_seq'] > fork['fork_trace_seq'],
                'INCOMPLETE_FORK', 'Missing post-fork entry/store observation')
        origin = origins[0]
        require(all(type(origin.get(k)) is int and origin[k] >= 0 for k in
                    ('entry_bytes', 'prefork_guest_store_bytes', 'child_guest_store_bytes'))
                and 0 < origin['prefork_guest_store_bytes'] + origin['child_guest_store_bytes']
                    <= origin['entry_bytes'] <= 15,
                'INCOMPLETE_FORK', 'Invalid guest-store counts for the selected instruction')
        receipt['entry_stores'] = origin
    save(receipt_path, receipt)
    return run, report, regions, verification, receipt, [s[1] for s in streams]


def validate_candidate_image(run, events, *, trace_archive=False, timing=None, origin=None):
    """Check the selected candidate's identity, bytes and event chain."""
    try:
        report, regions = ct_elf.load_capture(run.paths['report'], run.paths['dump'])
    except (KeyError, TypeError, AttributeError, OverflowError, RecursionError) as error:
        raise UnpackError('INVALID_CAPTURE', 'Malformed capture record: ' + str(error)) from error
    require(report.get('main_image_verified') is True
            and report.get('dse_check_enabled') is False
            and report.get('trace_archive_enabled') is trace_archive,
            'INVALID_CAPTURE', 'Require verified initial main image and bounded detector mode')
    require(report.get('capture_method') == 'candidate_entry_before_instruction'
            and report.get('capture_consistency') == SCOPE['capture_consistency']
            and report.get('capture_scope') == SCOPE['capture_scope']
            and report.get('process_snapshot') is False,
            'CAPTURE_TIMING_MISMATCH', 'Capture is not the declared observed candidate-entry image')
    candidates = report.get('oep_candidates')
    require(type(candidates) is list and 0 < len(candidates) <= 64,
            'INVALID_CAPTURE', 'Require a bounded candidate table')
    chosen = [c for c in candidates if c.get('selected') is True]
    require(len(chosen) == 1 and chosen[0].get('stale') is False
            and all(c.get('candidate_query') == 'NOT_RUN'
                    and c.get('alternative_query') == 'NOT_RUN' for c in candidates),
            'STALE_CANDIDATE', 'Require one current selected candidate without inherited solver results')
    candidate = chosen[0]
    candidate_id, sequence = candidate.get('candidate_id'), candidate.get('observed_trace_seq')
    require(type(candidate_id) is int and candidate_id > 0 and type(sequence) is int and sequence > 0,
            'INVALID_CAPTURE', 'Candidate identity/trace sequence is absent')
    entry = ct_elf.integer(report['oep'], 'oep')
    coordinates = (report.get('capture_candidate_id'), report.get('capture_trace_seq'),
        report.get('capture_pc'), report.get('capture_generation'), report.get('capture_epoch'),
        candidate.get('code_generation'), candidate.get('analysis_epoch'))
    require(all(type(value) is int and 0 <= value < 2**64 for value in coordinates),
            'INVALID_CAPTURE', 'Candidate/capture coordinates must be unsigned integers')
    require(report.get('capture_candidate_id') == candidate_id
            and report.get('capture_trace_seq') == sequence and report.get('capture_pc') == entry
            and report.get('capture_generation') == candidate.get('code_generation')
            and report.get('capture_epoch') == candidate.get('analysis_epoch'),
            'CAPTURE_TIMING_MISMATCH', 'Captured bytes and selected candidate coordinates differ')
    observed = [e for e in events if e.get('event_type') == 'oep_candidate_observed'
                and e.get('data', {}).get('candidate_id') == candidate_id]
    captured = [e for e in events if e.get('event_type') == 'candidate_image_captured'
                and e.get('data', {}).get('candidate_id') == candidate_id]
    selected = [e for e in events if e.get('event_type') == 'oep_candidate_selected']
    require(len(observed) == len(captured) == 1 and bool(selected),
            'INVALID_CAPTURE', 'Selected candidate lacks its observed/captured/selected event chain')
    for event in (observed[0], selected[-1]):
        data = event['data']
        require(data.get('candidate_id') == candidate_id and data.get('address') == entry
                and data.get('observed_trace_seq') == sequence
                and data.get('observed_code_generation') == candidate.get('code_generation')
                and data.get('observed_epoch') == candidate.get('analysis_epoch'),
                'INVALID_CAPTURE', 'Candidate event coordinates differ from the exported image')
    require(captured[0].get('status') == 'success'
            and captured[0]['data'].get('capture_trace_seq') == sequence
            and captured[0]['data'].get('bytes') == run.paths['dump'].stat().st_size,
            'INVALID_CAPTURE', 'Candidate capture event does not identify the retained image')
    if timing is not None:
        start = events[0].get('monotonic_us') if origin is None else origin
        timing.i386(start, observed[0], captured[0], selected[-1])
    return report, regions


def _failure(error, scope=SCOPE):
    summary = dict(schema_version=1, status='FAIL', reason=getattr(error, 'reason', type(error).__name__),
                   errors=[str(error)], **scope)
    if hasattr(error, 'mapping_diagnosis'):
        summary['mapping_diagnosis'] = error.mapping_diagnosis
    return summary


def _mapping_failure(qemu, artifacts, hashes, case, output, executions, **options):
    from unpacker.unpack_mapping import diagnose
    folder = output / 'mapping-diagnosis'
    try:
        report = diagnose(qemu, artifacts['packed'], artifacts['rebuilt'], case, folder, executions,
                          expected_hashes=hashes, **options)
        receipt = dict(status=report['status'], case_id=case['id'], report='mapping-diagnosis/report.json')
    except (OSError, subprocess.SubprocessError) as error:
        receipt = dict(status='INCONCLUSIVE', case_id=case['id'], detail=str(error))
    failure = UnpackError('CASE_EXECUTION_FAILED', f"Rebuilt SIGSEGV on {case['id']}. "
                          f"Mapping diagnosis: {receipt['status']}.")
    failure.mapping_diagnosis = receipt
    return failure


def unpack_sample(packed, output, *, qemu, plugin, cases, oracle=None, timeout=120,
                  rss_limit_mib=2048, capture_bytes=64 * 1024**2, follow_fork=False, diagnose_mappings=False,
                  argv0=None):
    """Fresh capture/rebuild and selected-case differential runs; no OEP proof."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    scope = SCOPE
    timing = PhaseTiming()
    score = dict(score=None, reason='no reference' if oracle is None else 'comparison not reached')
    try:
        require(type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= 300,
                'INVALID_BUDGET', 'Timeout must be positive and at most 300 seconds')
        require(type(capture_bytes) is int and 1 <= capture_bytes <= 64 * 1024**2,
                'INVALID_BUDGET', 'Capture byte budget must be between one byte and 64 MiB')
        cases = validate_cases(cases)
        packed = regular(packed, MAX_INPUT_ELF, 'Packed ELF')
        with packed.open('rb') as stream:
            header = stream.read(20)
        arm = header[:6] == b'\x7fELF\x01\x01' and header[18:20] == b'\x28\x00'
        if argv0 is None:
            argv0 = packed.name if arm else 'target.elf'
        require(isinstance(argv0, str) and argv0 and '\0' not in argv0 and len(os.fsencode(argv0)) <= 4096,
                'INVALID_INPUT', 'Invalid guest argv[0]')
        if arm:
            scope = ARM_SCOPE
            image = ElfImage(packed)
            require(image.target.file_type_id == 2 and not any(s.kind in (2, 3) for s in image.segments),
                    'UNSUPPORTED_PROFILE', 'Require a static little-endian ARM32 ET_EXEC')
            require(not diagnose_mappings, 'UNSUPPORTED_PROFILE', 'Mapping diagnosis requires the i386 profile')
        else:
            packed_image = ct_elf.read_elf(packed, packed_input=True)
        qemu = regular(qemu, 512 * 1024**2, 'QEMU executable')
        require(os.access(qemu, os.X_OK), 'INVALID_RUNTIME', 'Selected QEMU is not executable')
        runtime = Phase1Runtime.load(Path(plugin))
        identity = runtime.validate_qemu(qemu)
        environment = controlled_environment()
        save(output / 'cases.json', cases)
        inputs = output / 'inputs'
        inputs.mkdir()
        copied = inputs / 'packed.elf'
        copied.write_bytes(packed.read_bytes())
        copied.chmod(0o700)
        packed_sha256 = file_digest(copied)
        require(packed_sha256 == file_digest(packed), 'IDENTITY_CHANGED', 'Packed input changed while copying')
        if not arm:
            require(packed_image['sha256'] == packed_sha256, 'IDENTITY_CHANGED', 'Packed ELF changed after validation')
        shutil.copyfile(runtime.manifest, output / 'runtime-manifest.json')
        save(output / 'runtime.json', dict(qemu=identity, plugin_path=str(runtime.plugin),
            plugin_sha256=runtime.plugin_sha256, plugin_build_id=runtime.build_id,
            plugin_manifest_sha256=runtime.manifest_sha256, environment_additions=environment,
            host_runtime_trusted=True, control_channel_protection='unverified'))
        sources = output / 'source'
        sources.mkdir()
        source_files = (ROOT / 'unpack.py', ROOT / 'unpack_process.py', ROOT / 'phase_timing.py', ROOT / 'text_score.py',
                        ROOT / 'mvp/ct_elf.py', PROJECT / 'taintforge_env/phase1_runtime.py',
                        PROJECT / 'taintforge_env/elf_runtime.py', PROJECT / 'taintforge_env/elf_target.py')
        if arm:
            source_files += (ROOT / 'arm_image.py',)
        if diagnose_mappings:
            source_files += (ROOT / 'unpack_mapping.py',)
        source_hashes = {}
        for path in source_files:
            name = str(path.relative_to(PROJECT))
            target = sources / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            source_hashes[name] = file_digest(target)
        rebuilt = output / 'rebuilt.elf'
        if arm:
            report, reconstruction, evidence_paths, first_replay, family = arm_image.capture(
                copied, output, qemu, runtime.plugin, argv0, cases[0], capture_bytes, timing=timing,
                timeout=timeout, rss_limit_mib=rss_limit_mib, environment=environment, follow_fork=follow_fork)
            entry_fields = dict(architecture='arm', isa=report['isa'], entry=int(report['selected_oep'], 16),
                                runtime_pc=int(report['runtime_pc'], 16), capture_trace_seq=report['exec_seq'],
                                observed_capture_bytes=reconstruction['observed_bytes'])
            status = ARM_STATUS
            backing = report.get('backing')
            if backing in ('initial_elf_text', 'initial_elf_write_span'):
                entry_fields.update(rewritten_range=report['rewritten_range'],
                                    verified_store_bytes=report['verified_store_bytes'])
            if backing == 'initial_elf_text':
                scope = dict(scope, reconstruction_scope='Static ARM32 ELF with observed load bytes and PT_LOAD '
                             'extents and permissions inferred from the packed ELF section table.')
            elif backing == 'initial_elf_write_span':
                status = ARM_PACKED_LAYOUT_STATUS
                entry_fields['layout_source'] = reconstruction['layout_source']
                scope = dict(scope, reconstruction_scope='Static ARM32 ELF with the packed program headers '
                             'and PT_LOAD bytes observed at the selected entry.')
        else:
            status = FORK_STATUS if follow_fork else STATUS
            token = uuid.uuid4().hex
            run = Phase1Run(runtime, 'unpack-' + token, 'attempt-1', 'analysis-' + token,
                            output / 'capture')
            extras = (CAPTURE_EXTRAS if capture_bytes == 64 * 1024**2 else
                      tuple('tf-max-capture-bytes=' + str(capture_bytes)
                            if value.startswith('tf-max-capture-bytes=') else value
                            for value in CAPTURE_EXTRAS))
            if follow_fork:
                extras += ('tf-follow-fork=on',)
            option = run.plugin_argument(ir=False, extra=extras)
            command = [str(qemu), '-plugin', option, '-0', argv0, str(copied), *cases[0]['argv']]
            print('capture: new packed-ELF run; automatic candidate selection', flush=True)
            timing.enter('capture')
            captured_process = run_process(command, cases[0], output / 'capture-process',
                timeout=timeout, file_limit=64 * 1024**2, rss_limit_mib=rss_limit_mib,
                environment=environment, wait_for_group=follow_fork)
            timing.captured(captured_process)
            if captured_process['timed_out'] or captured_process['rss_limit_hit']:
                try:
                    timing.partial(run.events(final=False))
                except (OSError, ValueError, Phase1RuntimeError):
                    pass  # The failure verdict does not depend on a readable event prefix.
            save(output / 'capture-process.json', captured_process)
            require(compare_results([captured_process]), 'CAPTURE_PROCESS_FAILED',
                    'Capture run signaled, timed out or exceeded a resource budget')
            timing.enter('verify_capture')
            family = None
            if follow_fork:
                run, report, regions, verification, family, process_runs = select_fork_capture(
                    run, captured_process, output / 'process-capture.json', timing=timing)
            else:
                process_runs = [run]
                report, regions, verification = validate_capture(run, timing=timing)
            save(output / 'capture-verification.json', verification)
            timing.enter('rebuild')
            reconstruction = ct_elf.rebuild(run.paths['report'], run.paths['dump'], rebuilt, timing=timing)
            timing.enter('verify_image')
            save(output / 'rebuild.json', reconstruction)
            evidence_paths = [path for process in process_runs for path in process.paths.values() if path.is_file()]
            entry_fields = dict(entry=ct_elf.integer(report['oep'], 'oep'),
                                selected_candidate_id=report['capture_candidate_id'],
                                capture_trace_seq=report['capture_trace_seq'],
                                observed_capture_bytes=run.paths['dump'].stat().st_size)
            if 'mapped_zero_tail_bytes' in packed_image:
                entry_fields['packed_zero_tail_bytes'] = packed_image['mapped_zero_tail_bytes']
            if 'gnu_stack_evidence' in reconstruction:
                entry_fields['gnu_stack_evidence'] = reconstruction['gnu_stack_evidence']
        artifacts = {'packed': copied, 'rebuilt': rebuilt}
        artifact_hashes = {'packed': packed_sha256, 'rebuilt': reconstruction['elf_sha256']}
        require(file_digest(rebuilt) == artifact_hashes['rebuilt'],
                'IDENTITY_CHANGED', 'Rebuilt ELF differs from its reconstruction receipt')
        capture_hashes = {path: file_digest(path) for path in evidence_paths}
        oracle_receipt = None
        # No original ELF is examined until after reconstruction from observed RAM.
        if oracle is not None:
            timing.enter('oracle')
            original = regular(oracle, MAX_INPUT_ELF, 'Original comparison oracle')
            score = text_score(original, rebuilt)
            if arm:
                try:
                    entry = arm_image.check_reference(report, original)
                    checked = arm_image.check_image(rebuilt, original, report)
                except (ElfTargetError, ValueError) as exc:
                    raise UnpackError('REFERENCE_IMAGE_MISMATCH', str(exc)) from exc
                original_sha = entry['reference_sha256']
                oracle_receipt = dict(**entry, **checked, entry_exact=True, complete_exact_match=True)
            else:
                reference = ct_elf.read_elf(original, allow_tls=True)
                oracle_receipt = ct_elf.code_oracle(regions, ct_elf.integer(report['oep'], 'oep'), reference)
                original_tls, rebuilt_tls = reference.get('tls'), reconstruction.get('tls')
                if original_tls is not None:
                    start = original_tls['offset']
                    initializer = reference['data'][start:start + original_tls['filesz']]
                    oracle_receipt['tls_template_exact'] = (rebuilt_tls is not None and
                        all(original_tls[k] == rebuilt_tls[k] for k in
                            ('address', 'filesz', 'memsz', 'flags', 'align')) and
                        hashlib.sha256(initializer).hexdigest() == rebuilt_tls['initializer_sha256'])
                elif rebuilt_tls is not None:
                    oracle_receipt['tls_template_exact'] = False
                original_sha = reference['sha256']
            oracle_receipt.update(original_sha256=original_sha,
                original_read_after_reconstruction=True, original_used_as_reconstruction_input=False,
                original_prepack_history_authenticated=False)
            save(output / 'oracle.json', oracle_receipt)
            require(oracle_receipt['entry_exact'] and oracle_receipt['complete_exact_match']
                    and oracle_receipt.get('tls_template_exact', True),
                    'REFERENCE_IMAGE_MISMATCH', 'Observed entry, executable bytes or TLS differ from the optional original')
            oracle_copy = inputs / 'original.elf'
            if arm:
                shutil.copyfile(original, oracle_copy)
            else:
                oracle_copy.write_bytes(reference['data'])
            oracle_copy.chmod(0o700)
            artifacts['original'] = oracle_copy
            artifact_hashes['original'] = original_sha
            require(file_digest(oracle_copy) == artifact_hashes['original'],
                    'IDENTITY_CHANGED', 'Copied original differs from its oracle identity')
        timing.enter('replay')
        comparisons = []
        for index, case in enumerate(cases):
            row = {'id': case['id'], 'executions': {}, 'matched': False}
            comparisons.append(row)
            save(output / 'comparisons.json', comparisons)
            results = []
            for name, path in artifacts.items():
                executions = []
                row['executions'][name] = executions
                execute = arm_image.run_guest if arm else run_process
                if follow_fork:
                    role = family['selected_role'] if name == 'packed' else 'parent'
                    execute = partial(run_fork_replay, plugin=runtime.plugin, payload_role=role)
                    if arm:
                        execute = partial(execute, file_limit=64 * 1024**2, output_limit=arm_image.OUTPUT_LIMIT)
                if not arm:
                    # RLIMIT_FSIZE also applies to the unpacker's internal memfd.
                    execute = partial(execute, file_limit=2 * 1024**2, output_limit=1024**2)
                for repeat in range(2):
                    command = [str(qemu), '-0', argv0, str(path), *case['argv']]
                    directory = output / 'runs' / f'case-{index:03d}' / name / str(repeat)
                    limits = dict(timeout=timeout, rss_limit_mib=rss_limit_mib, environment=environment)
                    if arm and name == 'rebuilt' and index == 0 and repeat == 0:
                        result = first_replay
                    else:
                        result = execute(command, case, directory, **limits)
                        timing.replay(name, result)
                    executions.append(result)
                    results.append(result)
                    save(output / 'comparisons.json', comparisons)
                    limited = any(result[k] for k in ('timed_out', 'rss_limit_hit', 'output_limit_exceeded'))
                    if (diagnose_mappings and name == 'rebuilt' and result['returncode'] == -signal.SIGSEGV
                            and not limited and 'process_exit_error' not in result):
                        error = _mapping_failure(qemu, artifacts, artifact_hashes, case, output,
                            row['executions'], timeout=timeout, rss_limit_mib=rss_limit_mib,
                            environment=environment, follow_fork=family is not None and family['fork'] is not None,
                            replay_process=execute, argv0=argv0)
                        row['mapping_diagnosis'] = error.mapping_diagnosis
                        save(output / 'comparisons.json', comparisons)
                        raise error
                    if not follow_fork or limited:
                        require(compare_results([result]), 'CASE_EXECUTION_FAILED',
                                'Execution signaled, timed out or exceeded a resource budget on case ' + case['id'])
                    if 'process_exit_error' in result:
                        error = result['process_exit_error']
                        raise UnpackError(error['reason'], f"{case['id']} ({name}): {error['detail']}")
                    check_expected(case, result, name)
            stable = not follow_fork or all(compare_results(repeats, same_process_tree=True)
                                            for repeats in row['executions'].values())
            if not stable or not compare_results(results):
                detail = 'Behavior or repetition determinism differs on case ' + case['id']
                if follow_fork:
                    for name, runs in row['executions'].items():
                        outcomes = [{role: item['returncode'] for role, item in run['process_exits'].items()}
                                    for run in runs]
                        detail += f' | {name} exits {outcomes}'
                raise UnpackError('SELECTED_CASE_MISMATCH', detail)
            row['matched'] = True
            save(output / 'comparisons.json', comparisons)
            print('unpack: matched ' + case['id'], flush=True)
        timing.enter('finalize')
        require(file_digest(copied) == packed_sha256 and file_digest(packed) == packed_sha256,
                'IDENTITY_CHANGED', 'Packed input changed during execution')
        require(all(file_digest(path) == artifact_hashes[name] for name, path in artifacts.items()),
                'IDENTITY_CHANGED', 'Reconstructed or original ELF changed during execution')
        require(all(file_digest(path) == digest for path, digest in capture_hashes.items()),
                'IDENTITY_CHANGED', 'Captured evidence changed during differential execution')
        require(file_digest(qemu) == identity['sha256']
                and file_digest(runtime.plugin) == runtime.plugin_sha256
                and file_digest(runtime.manifest) == runtime.manifest_sha256,
                'IDENTITY_CHANGED', 'Selected host runtime changed during execution')
        summary = dict(schema_version=1, status=status, errors=[], **scope,
            packed_sha256=packed_sha256, rebuilt_sha256=artifact_hashes['rebuilt'], guest_argv0=argv0,
            **entry_fields, capture_case_id=cases[0]['id'],
            source_files_sha256=source_hashes, cases=len(cases), repetitions_per_artifact=2,
            guest_executions=len(cases) * len(artifacts) * 2,
            capture_guest_executions=1, compared_artifacts=list(artifacts),
            capture_budget_bytes=capture_bytes,
            comparison_fields=['returncode', 'stdout_sha256', 'stderr_sha256', 'output_files'],
            all_selected_cases_match=True, historical_milestones_required=False,
            original_required=False, original_used_as_reconstruction_input=False,
            optional_original_compared=oracle is not None,
            original_sha256=oracle_receipt['original_sha256'] if oracle_receipt else None,
            reconstructed_elf_bytes=rebuilt.stat().st_size,
            original_program_headers_recovered=False, original_section_table_recovered=False,
            fresh_process_per_execution=True,
            scope='Observed selected candidate image and equivalence on the supplied finite case set under the selected trusted QEMU/plugin. No formal OEP theorem is established.')
        if arm:
            summary.update(observed_program_headers_preserved=backing != 'initial_elf_text',
                           original_program_headers_recovered=True if oracle is not None else None,
                           elf_flags=reconstruction['elf_flags'], bss_bytes=reconstruction['bss_bytes'],
                           output_limit_bytes=arm_image.OUTPUT_LIMIT)
        if family is not None:
            if status == FORK_STATUS:
                family['artifact_sha256'] = dict(packed=packed_sha256, rebuilt=artifact_hashes['rebuilt'],
                    report=reconstruction['report_sha256'], dump=reconstruction['dump_sha256'],
                    comparisons=file_digest(output / 'comparisons.json'), cases=file_digest(output / 'cases.json'))
                save(output / 'process-capture.json', family)
            summary['process_capture'] = family
            summary['comparison_fields'].append('process_exits')
        summary.update(text_score=score, timings=timing.finish())
        save(output / 'summary.json', summary)
        return summary
    except (UnpackError, ct_elf.CaptureError, ElfTargetError, Phase1RuntimeError, OSError, ValueError,
            KeyError, TypeError, subprocess.SubprocessError) as error:
        failure = _failure(error, scope)
        failure.update(text_score=score, timings=timing.finish(failed=True))
        save(output / 'summary.json', failure)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packed', type=Path)
    parser.add_argument('--argv0', help='Guest invocation name (ARM defaults to the filename, i386 to target.elf)')
    parser.add_argument('--follow-fork', action='store_true',
                        help='Follow one private i386 or ARM32 fork or fork-equivalent clone before the first OEP candidate')
    parser.add_argument('--cases', required=True, type=Path)
    parser.add_argument('--qemu', required=True, type=Path)
    parser.add_argument('--plugin', type=Path)
    parser.add_argument('--qemu-include', type=Path)
    parser.add_argument('--oracle', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--rss-limit-mib', type=int, default=2048)
    parser.add_argument('--capture-bytes', type=int, default=64 * 1024**2)
    parser.add_argument('--diagnose-mappings', action='store_true',
                        help='On a rebuilt SIGSEGV, trace a missing private RW mapping and replay a diagnostic copy')
    args = parser.parse_args(argv)
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='unpack-new.', dir=ROOT)) / 'probe'
    if output.exists() or output.is_symlink():
        print('FAIL: OUTPUT_EXISTS: Refusing to overwrite ' + str(output))
        return 1
    print('Results:', output, flush=True)
    entered_unpack = False
    try:
        cases = read_cases(args.cases)
        plugin = args.plugin
        if plugin is None:
            output.parent.mkdir(parents=True, exist_ok=True)
            build_base = Path(tempfile.mkdtemp(prefix='unpack-build.', dir=output.parent))
            plugin = build_plugin(args.qemu_include or os.environ.get('TF_QEMU_INCLUDE'), build_base / 'plugin')
        entered_unpack = True
        report = unpack_sample(args.packed, output, qemu=args.qemu, plugin=plugin,
            diagnose_mappings=args.diagnose_mappings, argv0=args.argv0,
            cases=cases, oracle=args.oracle, timeout=args.timeout,
            rss_limit_mib=args.rss_limit_mib, capture_bytes=args.capture_bytes, follow_fork=args.follow_fork)
        print(report['status'])
        return 0
    except (UnpackError, ct_elf.CaptureError, ElfTargetError, Phase1RuntimeError, OSError, ValueError,
            KeyError, TypeError, subprocess.SubprocessError) as error:
        if not entered_unpack:
            try:
                output.mkdir(parents=True, exist_ok=False)
            except FileExistsError:
                print('FAIL: OUTPUT_EXISTS: Refusing to overwrite ' + str(output))
                return 1
            save(output / 'summary.json', _failure(error))
        elif isinstance(error, FileExistsError) and error.filename == str(output):
            print('FAIL: OUTPUT_EXISTS: Refusing to overwrite ' + str(output))
            return 1
        print('FAIL:', getattr(error, 'reason', type(error).__name__) + ':', error)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
