"""Single-folder archives. No cleartext intermediate ZIP and no source deletion."""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import os
import stat
import tempfile

import vault as v

MAX_INDEX = 64 * 1024 * 1024
MAX_ENTRIES = 250_000


def directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.is_symlink() or
            getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f'Choose a local folder without junctions or placeholders:\n{path}')
    return info


def validate_root(source, keys):
    directory(source)
    real = source.resolve(strict=True)
    if real != source or not real.name or str(real).startswith('\\\\'):
        raise ValueError('Select a local folder below the drive root, without links.')
    v.safe_name(real.name)
    if not keys.is_dir():
        raise FileNotFoundError('Reconnect the key drive.')
    protected = [Path(__file__).resolve().parent, Path(v.sys.executable).resolve(), keys.resolve(), Path.home().resolve()]
    if real.is_relative_to(keys.resolve()) or any(p.is_relative_to(real) for p in protected):
        raise ValueError('Choose a folder separate from FileLocker, the user root and the key store.')
    for setting in ('SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData'):
        if setting in os.environ and real.is_relative_to(Path(os.environ[setting]).resolve()):
            raise ValueError('Choose your own documents outside system folders.')


def snapshot(root):
    records = {}
    pending = [root]
    while pending:
        folder = pending.pop()
        before = directory(folder)
        v.check_source(folder)
        for item in sorted(folder.iterdir(), key=lambda p: p.name):
            v.safe_name(item.name)
            info = item.lstat()
            if stat.S_ISDIR(info.st_mode):
                directory(item)
                pending.append(item)
                size = None
            else:
                info = v.regular(item)
                v.check_source(item)
                size = info.st_size
            records[item.relative_to(root).as_posix()] = (size, v.stamp(info))
            if len(records) > MAX_ENTRIES:
                raise ValueError('Folder exceeds 250,000 items. Choose a smaller folder.')
        if v.stamp(directory(folder)) != v.stamp(before):
            raise ValueError('Folder changed during inspection.')
    return records


def index_bytes(records):
    entries = [[name, size, *v.times(mark)] for name, (size, mark) in records.items()]
    raw = json.dumps(entries, ensure_ascii=False, separators=(',', ':')).encode('utf8')
    if len(raw) > MAX_INDEX:
        raise ValueError('Folder index exceeds 64 MiB. Choose a smaller folder.')
    return len(raw).to_bytes(8, 'big') + raw


def blocks(root, records, prefix):
    yield prefix
    for name, (size, fingerprint) in records.items():
        if size is None:
            continue
        path = root / name
        if v.stamp(v.regular(path)) != fingerprint:
            raise ValueError(f'File changed during inspection:\n{path}')
        with path.open('rb') as f:
            if v.stamp(os.fstat(f.fileno())) != fingerprint:
                raise ValueError('Folder changed while opening a file.')
            remaining = size
            while remaining:
                chunk = v.exact(f, min(remaining, v.BLOCK))
                remaining -= len(chunk)
                yield chunk
            if f.read(1) or v.stamp(os.fstat(f.fileno())) != fingerprint:
                raise ValueError('Folder changed during locking.')


class Reader:
    def __init__(self, parts):
        self.parts = parts
        self.left = memoryview(b'')

    def read(self, count):
        result = bytearray()
        while len(result) < count:
            if not self.left:
                self.left = memoryview(next(self.parts, b''))
                if not self.left:
                    break
            take = min(count - len(result), len(self.left))
            result.extend(self.left[:take])
            self.left = self.left[take:]
        return bytes(result)


@dataclass
class Receipt:
    source: Path
    target: Path
    keys: Path
    records: dict
    expected: tuple
    digest: bytes
    source_stamp: tuple

    @property
    def count(self):
        return sum(size is not None for size, _ in self.records.values())

    def confirm_unchanged(self):
        validate_root(self.source, self.keys)
        if (v.stamp(directory(self.source)) != self.source_stamp or
                snapshot(self.source) != self.records):
            raise ValueError('Folder changed. Keep the original and create a fresh archive.')

    def recheck(self, progress=v.QUIET):
        """Re-read both sides after the owner has decided whether to recycle."""
        self.confirm_unchanged()
        before = v.regular(self.target)
        v.verify(self.target, self.keys, self.expected, self.digest, v.FOLDER)
        digest = hashlib.sha256()
        done = 0
        for part in blocks(self.source, self.records, index_bytes(self.records)):
            digest.update(part)
            done += len(part)
            progress(done, self.expected[2])
        if digest.digest() != self.digest:
            raise ValueError('Source contents changed. Keep the original.')
        self.confirm_unchanged()
        v.unchanged(self.target, before)


def lock_folder(path, keys=v.KEY_DIR, recovery=False, progress=v.QUIET):
    source, keys = Path(path).absolute(), Path(keys).absolute()
    validate_root(source, keys)
    target = source.with_name(source.name + '.folder.locked')
    v.check_target(target, keys)
    root_stamp = v.stamp(directory(source))
    records = snapshot(source)
    prefix = index_bytes(records)
    total = len(prefix) + sum(size or 0 for size, _ in records.values())
    ident, key = os.urandom(16), os.urandom(32)
    parse_index(prefix[8:], total - len(prefix), timed=True)
    expected = (ident.hex(), source.name, total)
    with v.staging(source.parent) as (temp, out):
        parts = blocks(source, records, prefix)
        try:
            digest = v.seal(Reader(parts), out, source.name, total, ident, key, progress, v.FOLDER, v.times(root_stamp))
        finally:
            parts.close()
        v.flush(out)
        result = Receipt(source, target, keys, records, expected, digest, root_stamp)
        result.confirm_unchanged()
        v.save_checked(temp, keys, key, expected, digest, recovery, v.FOLDER)
        result.confirm_unchanged()
        v.publish(temp, target, True)
    return result


def parse_index(data, payload_size, timed=False):
    records = json.loads(data.decode('utf8'))
    if not isinstance(records, list) or len(records) > MAX_ENTRIES:
        raise ValueError('Invalid folder index.')
    known = {'': True}
    folded = set()
    total = 0
    for row in records:
        if not isinstance(row, list) or len(row) != (4 if timed else 2):
            raise ValueError('Invalid folder entry.')
        name, size = row[:2]
        if timed:
            v.valid_times(row[2:])
        if not isinstance(name, str) or (size is not None and (type(size) is not int or size < 0)):
            raise ValueError('Invalid folder entry.')
        for part in name.split('/'):
            v.safe_name(part)
        parent = name.rpartition('/')[0]
        if name.casefold() in folded or not known.get(parent):
            raise ValueError('Duplicate path or missing parent directory.')
        folded.add(name.casefold())
        known[name] = size is None
        total += size or 0
    if total != payload_size:
        raise ValueError('Folder size does not match the index.')
    return records


class Extractor:
    """Accept authenticated plaintext blocks, keeping unfinished files in staging."""
    def __init__(self, root, total):
        self.root, self.total = root, total
        self.pending = bytearray()
        self.prefix_size = 0
        self.index = None
        self.file = None
        self.remaining = 0
        self.names = []
        self.metadata = {}
        self.dates = {}

    def advance(self):
        while not self.remaining:
            if self.file is not None:
                v.flush(self.file)
                self.file = None
            row = next(self.index, None)
            if row is None:
                return
            name, size = row
            path = self.root / name
            if path.resolve().parent != path.parent or not path.resolve().is_relative_to(self.root):
                raise ValueError('Unsafe restore path.')
            if size is None:
                path.mkdir()
            else:
                self.file = path.open('xb')
                self.remaining = size

    def write(self, block):
        if self.index is None:
            self.pending.extend(block)
            if len(self.pending) < 8:
                return
            length = int.from_bytes(self.pending[:8], 'big')
            self.prefix_size = length + 8
            if length > MAX_INDEX or self.prefix_size > self.total:
                raise ValueError('Invalid index length.')
            if len(self.pending) < self.prefix_size:
                return
            self.prefix = bytes(self.pending[:self.prefix_size])
            timed = self.metadata.get('times') is not None
            rows = parse_index(self.prefix[8:], self.total - self.prefix_size, timed)
            if timed:
                self.dates = {row[0]: tuple(row[2:]) for row in rows}
            self.names = [row[:2] for row in rows]
            self.index = iter(self.names)
            block = bytes(self.pending[self.prefix_size:])
            self.pending.clear()
            self.advance()
        view = memoryview(block)
        while view:
            if not self.remaining:
                raise ValueError('Unexpected file data.')
            take = min(self.remaining, len(view))
            self.file.write(view[:take])
            self.remaining -= take
            view = view[take:]
            self.advance()

    def verify(self, expected):
        if self.index is None or self.remaining or self.file:
            raise ValueError('Incomplete folder.')
        records = snapshot(self.root)
        if {name: size for name, (size, _) in records.items()} != dict(self.names):
            raise ValueError('Unexpected restored contents.')
        digest = hashlib.sha256()
        for chunk in blocks(self.root, {name: records[name] for name, _ in self.names}, self.prefix):
            digest.update(chunk)
        if digest.digest() != expected:
            raise ValueError('Restored contents failed verification.')
        # Children first. Creating a child changes its parent's last-write time.
        for name in reversed(self.dates):
            v.restore_times(self.root / name, self.dates[name])
        v.restore_times(self.root, self.metadata.get('times'))


def restore_folder(source, before, keys, expected, parent, progress):
    _, name, size = expected
    parent = Path(parent).absolute()
    directory(parent)
    if parent.resolve() != parent:
        raise ValueError('Choose a restore folder without links.')
    target = parent / name
    v.check_target(target, keys)
    with tempfile.TemporaryDirectory(prefix='.locker-restore-', dir=parent) as work:
        tree = Path(work) / 'tree'
        tree.mkdir()
        sink = Extractor(tree, size)
        try:
            with source.open('rb') as stream:
                digest = v.unseal(stream, keys, sink, progress, expected, v.FOLDER, sink.metadata)
        finally:
            if sink.file:
                sink.file.close()
        sink.verify(digest)
        v.unchanged(source, before)
        v.available(target)
        tree.rename(target)  # Win32 rename refuses an existing destination.
        v.check_times(target, sink.metadata['times'])
        for name, pair in sink.dates.items():
            v.check_times(target / name, pair)
    return target
