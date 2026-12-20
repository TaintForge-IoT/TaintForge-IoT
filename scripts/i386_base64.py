"""Read native byte-shadow observations for pinned i386 BusyBox images."""

import json
import re


IMAGES = {
    'original': '8b6e860e9706021344579bbe316b7fa0531eb0112f36a89e69c0eb0222a1728a',
    'rebuilt': '8597364e774a6a7fe621a36cde205092e922ad16dacb00101bea9fbf0bfa0328',
    'rebuilt_relro': '04bfaa60eebe41eb1ea3c4a948c220385c78e0c91769144b1fe54b4df996bbf6',
}
STDIO = re.compile(rb'^\s*\d+ (read\(0|write\(1),(0x[0-9a-f]+),\d+\)\s*=\s*(-?\d+)\b', re.MULTILINE)
STDERR_WRITE = re.compile(rb'^\s*\d+ writev?\(2,', re.MULTILINE)


def plugin_options(plugin, directory):
    options = [str(plugin), 'dse-check=off', 'ir-check=off', 'ir-trace-capacity=16384',
               'runtime-log=summary', f'dta-i386-base64-report={directory / "observer.jsonl"}']
    return ['-d', 'strace', '-D', directory / 'observer.strace', '-plugin',
            ','.join(option.replace(',', ',,') for option in options)]


def byte_row(cell):
    if type(cell['value']) is not int or not 0 <= cell['value'] <= 255:
        raise ValueError('invalid native byte value')
    offsets = cell['stdin_offsets']
    if not isinstance(offsets, list) or not all(type(pos) is int for pos in offsets):
        raise ValueError('invalid native stdin offsets')
    complete = cell['data_complete'] is True and type(cell['other_roots']) is int and cell['other_roots'] == 0
    return {'value': cell['value'], 'data_offsets': sorted(offsets), 'external_data': not complete}


def receipt_rows(path, trace, image, packets, stdout):
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    if not records or not all(isinstance(row, dict) for row in records):
        raise ValueError('missing native observation')
    finish = records[-1]
    if (finish != dict(event='finish', schema=1, status='observed', reason='stdout_verified', image_sha256=image)
            or type(finish['schema']) is not int):
        raise ValueError(f'native observation incomplete: {finish.get("reason", "missing finish")}')
    data = b''.join(packets)
    quartet = ['accumulator_reset', *(['decoder_load'] * 4), 'decoder_store', 'decoder_store']
    expected_events = (['read'] * (len(packets) + 1) + quartet * (len(data) // 4)
                       + ['accumulator_reset', 'decoder_load', 'write', 'finish'])
    if [row['event'] for row in records] != expected_events:
        raise ValueError('incomplete or out-of-order native observation')
    reads = [row for row in records if row['event'] == 'read']
    loads = [row for row in records if row['event'] == 'decoder_load']
    stores = [row for row in records if row['event'] == 'decoder_store']
    writes = [row for row in records if row['event'] == 'write']
    calls = [('read' if op == b'read(0' else 'write', int(address, 16), int(size))
             for op, address, size in STDIO.findall(trace)]
    native_calls = [(row['event'], row['address'], len(row['bytes'])) for row in records
                    if row['event'] in ('read', 'write')]
    if calls != native_calls or len(writes[0]['bytes']) != len(stdout):
        raise ValueError('native read/write observations disagree with the guest syscalls')
    offset = 0
    for row, packet in zip(reads, (*packets, b''), strict=True):
        for cell, value in zip(row['bytes'], packet, strict=True):
            if byte_row(cell) != dict(value=value, data_offsets=[offset], external_data=False):
                raise ValueError('native read labels disagree with stdin')
            offset += 1
    resets = [row for row in records if row['event'] == 'accumulator_reset']
    if [(row['pc'], row['input_offset'], row['after']) for row in resets] != [
            (0x81D451B, pos, 0) for pos in range(0, offset + 1, 4)]:
        raise ValueError('missing accumulator reset at a quartet boundary')
    start = loads[0]['address']
    for pos, (row, value) in enumerate(zip(loads, data + b'\0', strict=True)):
        offsets = [pos] if pos < len(data) else []
        if (row['pc'] != 0x81D451D or row['address'] != start + pos or len(row['bytes']) != 1
                or byte_row(row['bytes'][0]) != dict(value=value, data_offsets=offsets, external_data=False)):
            raise ValueError('decoder load disagrees with the staged input')
    expected_stores = [(pc, start + pos + lane, size) for pos in range(0, len(stdout), 3)
                       for pc, lane, size in ((0x81D458A, 0, 1), (0x81D4590, 1, 2))]
    if [(row['pc'], row['address'], len(row['bytes'])) for row in stores] != expected_stores:
        raise ValueError('decoder stores disagree with the output layout')
    return ([byte_row(cell) for row in stores for cell in row['bytes']],
            [byte_row(cell) for cell in writes[0]['bytes']])
