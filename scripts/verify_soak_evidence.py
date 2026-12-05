#!/usr/bin/env python3
"""Validate an explicit recorded evidence shape; never start or attest a soak."""
import argparse
import json
import os
import re
import stat
import sys

MANIFEST_BYTES = 4096
TRACE_BYTES = 16 * 1024 * 1024
MAX_ROWS = 12000
MIN_SPAN_MS = 72 * 60 * 60 * 1000
MAX_INTEGER = (1 << 63) - 1
MANIFEST_KEYS = {
    'schema', 'runId', 'revision', 'artifactSha256', 'mode', 'imageId', 'cadenceMs', 'maxGapMs',
}
ROW_KEYS = {
    'sequence', 'elapsedMs', 'runId', 'revision', 'artifactSha256', 'mode', 'imageId',
    'identity', 'health', 'workloads', 'metrics',
}
IDENTITY_KEYS = {'bootId', 'pid', 'processStartTicks', 'containerId', 'containerStartUnixMs'}
WORKLOAD_KEYS = {'authenticated_state', 'file_byte_match', 'scheduled_observation', 'public_assets'}
METRIC_KEYS = {'postGcHeapBytes', 'fdCount', 'childCount', 'diskBytes'}
RUN = re.compile(r'[a-f0-9]{32}')
REV = re.compile(r'[a-f0-9]{40}')
SHA = re.compile(r'[a-f0-9]{64}')
IMAGE = re.compile(r'sha256:[a-f0-9]{64}')
BOOT = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')


class EvidenceError(ValueError):
    pass


def require(ok):
    if not ok:
        raise EvidenceError('soak_evidence_invalid')


def closed(value, keys):
    return type(value) is dict and value.keys() == keys


def integer(value, low=0, high=MAX_INTEGER):
    return type(value) is int and low <= value <= high


def token(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def unique_dict(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError


def read_json(path, limit):
    """Read one finite regular export without following a final symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            first = os.fstat(stream.fileno())
            if not stat.S_ISREG(first.st_mode) or not 1 <= first.st_size <= limit:
                raise ValueError
            raw = stream.read(limit + 1)
            last = os.fstat(stream.fileno())
            if (first.st_size != len(raw) or len(raw) > limit
                    or (first.st_size, first.st_mtime_ns, first.st_ctime_ns)
                    != (last.st_size, last.st_mtime_ns, last.st_ctime_ns)):
                raise ValueError
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_dict,
                          parse_constant=reject_constant)
    except (AttributeError, OSError, ValueError, RecursionError):
        raise EvidenceError('soak_input_invalid') from None


def verify(manifest, trace):
    require(closed(manifest, MANIFEST_KEYS)
            and integer(manifest['schema'], 1, 1)
            and token(manifest['runId'], RUN)
            and token(manifest['revision'], REV)
            and token(manifest['artifactSha256'], SHA)
            and manifest['mode'] in ('native', 'compose'))
    compose = manifest['mode'] == 'compose'
    require(token(manifest['imageId'], IMAGE) if compose else manifest['imageId'] is None)
    cadence, gap = manifest['cadenceMs'], manifest['maxGapMs']
    require(integer(cadence, 30000, 300000) and integer(gap, cadence, min(2 * cadence, 300000)))
    require(closed(trace, {'schema', 'samples'}) and integer(trace['schema'], 1, 1)
            and type(trace['samples']) is list and 2 <= len(trace['samples']) <= MAX_ROWS)

    identity = None
    previous = None
    for index, row in enumerate(trace['samples']):
        require(closed(row, ROW_KEYS)
                and integer(row['sequence'], index, index)
                and integer(row['elapsedMs'])
                and all(row[key] == manifest[key] for key in ('runId', 'revision', 'artifactSha256', 'mode', 'imageId'))
                and row['health'] == 'ready')
        elapsed = row['elapsedMs']
        require(elapsed == 0 if previous is None else (cadence + 1) // 2 <= elapsed - previous <= gap)
        previous = elapsed

        current = row['identity']
        require(closed(current, IDENTITY_KEYS)
                and token(current['bootId'], BOOT)
                and integer(current['pid'], 1, (1 << 31) - 1)
                and integer(current['processStartTicks'], 1))
        if compose:
            require(token(current['containerId'], SHA)
                    and integer(current['containerStartUnixMs'], 1))
        else:
            require(current['containerId'] is None and current['containerStartUnixMs'] is None)
        if identity is None:
            identity = current
        require(current == identity)

        workloads, metrics = row['workloads'], row['metrics']
        require(closed(workloads, WORKLOAD_KEYS) and all(value == 'ok' for value in workloads.values()))
        require(closed(metrics, METRIC_KEYS) and all(integer(value) for value in metrics.values()))
    require(previous >= MIN_SPAN_MS)
    return {
        'status': 'continuity-well-formed', 'growth': 'not-assessed',
        'revision': manifest['revision'], 'samples': len(trace['samples']), 'elapsedMs': previous,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--expected', required=True, help='explicit trusted expectation JSON')
    parser.add_argument('--trace', required=True, help='explicit immutable recorded trace JSON')
    args = parser.parse_args()
    try:
        result = verify(read_json(args.expected, MANIFEST_BYTES), read_json(args.trace, TRACE_BYTES))
    except EvidenceError as error:
        print(error, file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
