"""Authenticated streaming containers for FileLocker files and folders."""
import hashlib
from functools import lru_cache
import sys
import master
import layout
import os
from pathlib import Path, PureWindowsPath
import shutil
import stat
import struct
import tempfile
from contextlib import contextmanager

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from legacy import MAGIC, KEY_MAGIC, KEY_DIR, unlock_bytes, unlock_with_key, read_limited

V3 = b'ATHENALOCK3\0'
FOLDER = b'ATHENAFOLD1\0'
TIMED = {V3: b'ATHENALOCK4\0', FOLDER: b'ATHENAFOLD2\0'}
BASE_FORMAT = {value: key for key, value in TIMED.items()}
BLOCK = 4 * 1024 * 1024
FORMATS = (V3, FOLDER, MAGIC, KEY_MAGIC)
QUIET = lambda done, total: None


def supports_streams(path):
    """Determine the actual volume, including mounted drives. Unknown means stop."""
    import ctypes as ct
    from ctypes import wintypes as w
    api = ct.WinDLL('kernel32', use_last_error=True)
    api.GetVolumePathNameW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD]
    ptr = ct.POINTER(w.DWORD)
    api.GetVolumeInformationW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD, ptr, ptr, ptr, w.LPWSTR, w.DWORD]
    volume = ct.create_unicode_buffer(32768)
    flags = w.DWORD()
    if (api.GetVolumePathNameW(str(path.resolve(strict=True)), volume, len(volume))
            and api.GetVolumeInformationW(volume.value, None, 0, None, None, ct.byref(flags), None, 0)):
        return bool(flags.value & 0x40000)  # FILE_NAMED_STREAMS
    return None


def stream_error(path, code):
    if code == 38:
        return
    if code in (1, 50, 87):
        if supports_streams(path) is False:
            return
        raise OSError(f'Windows could not verify extra file streams ({code}). Try a local NTFS volume.')
    import ctypes as ct
    raise ct.WinError(code)


def check_source(path):
    safe_name(path.name)
    app = Path(__file__).resolve().parent
    if (path.resolve() in (Path(sys.executable).resolve(), app.parent / 'Start-FileLocker.cmd', app.parent / 'FileLocker.pyz', app) or
            (path.resolve().parent == app and path.name.lower() in
             {'locker.py', 'vault.py', 'legacy.py', 'folders.py', 'saved.py', 'master.py', 'pinlock.py', 'location.py', 'layout.py'})):
        raise ValueError('Do not lock FileLocker itself.')
    if os.name != 'nt':
        return
    # Replacing a file via a fresh wrapper would discard named NTFS streams.
    import ctypes as ct
    from ctypes import wintypes as win

    class Stream(ct.Structure):
        _fields_ = [('size', ct.c_longlong), ('name', ct.c_wchar * 296)]

    api = ct.WinDLL('kernel32', use_last_error=True)
    first, more = api.FindFirstStreamW, api.FindNextStreamW
    first.argtypes = [win.LPCWSTR, win.DWORD, ct.POINTER(Stream), win.DWORD]
    first.restype = win.HANDLE
    more.argtypes = [win.HANDLE, ct.POINTER(Stream)]
    more.restype = win.BOOL
    api.FindClose.argtypes = [win.HANDLE]
    info = Stream()
    handle = first(str(path), 0, ct.byref(info), 0)
    if handle == win.HANDLE(-1).value:
        return stream_error(path, ct.get_last_error())
    try:
        while True:
            if info.name != '::$DATA':
                raise ValueError('This file has extra Windows data streams. Left unchanged to avoid losing them.')
            if not more(handle, ct.byref(info)):
                if ct.get_last_error() != 38:
                    raise ct.WinError(ct.get_last_error())
                return
    finally:
        api.FindClose(handle)


def regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('Choose a regular file, without links or cloud placeholders.')
    return info


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            getattr(info, 'st_birthtime_ns', info.st_ctime_ns))


# Exact Windows FILETIME ticks, without floating point or timezone conversion.
EPOCH = 116444736000000000


def times(fingerprint):
    return tuple(fingerprint[i] // 100 + EPOCH for i in (4, 3))


def valid_times(pair):
    if len(pair) != 2 or any(type(n) is not int or not 0 < n < 2**63 for n in pair):
        raise ValueError('Invalid archive timestamps.')
    return tuple(pair)


def check_times(path, pair):
    if pair and times(stamp(path.lstat())) != pair:
        raise OSError(f'Cannot preserve exact timestamps for {path.name}. Keep the archive and restore on NTFS.')


@lru_cache(maxsize=1)
def _time_api():
    import ctypes as ct
    from ctypes import wintypes as w
    api = ct.WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ct.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    api.CreateFileW.restype = w.HANDLE
    api.SetFileTime.argtypes = [w.HANDLE, ct.POINTER(w.FILETIME), ct.POINTER(w.FILETIME), ct.POINTER(w.FILETIME)]
    api.SetFileTime.restype = w.BOOL
    api.CloseHandle.argtypes = [w.HANDLE]
    return api


def restore_times(path, pair):
    if not pair:
        return
    created, modified = valid_times(pair)
    if os.name != 'nt':
        raise OSError('Use FileLocker on Windows to restore creation times.')
    import ctypes as ct
    from ctypes import wintypes as w
    api = _time_api()
    def ft(n):
        return w.FILETIME(n & 0xffffffff, n >> 32)
    # FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, allow directories and never follow reparse points.
    handle = api.CreateFileW(str(path), 0x100, 7, None, 3, 0x02200000, None)
    if handle == w.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        if not api.SetFileTime(handle, ct.byref(ft(created)), None, ct.byref(ft(modified))):
            code = ct.get_last_error()
            if code == 87:
                raise OSError('Windows rejected the original timestamps (87). Retry restoration on NTFS.')
            raise ct.WinError(code)
    finally:
        api.CloseHandle(handle)
    check_times(path, pair)


def unchanged(path, before):
    if stamp(regular(path)) != stamp(before):
        raise ValueError('File changed during the operation. Check the current file and try again.')


def safe_name(name):
    if (not name or name in ('.', '..') or name[-1] in '. ' or
            any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name) or
            PureWindowsPath(name).is_reserved() or '\0' in name):
        raise ValueError('Unsafe or unsupported filename.')
    return name


def available(target):
    if os.path.lexists(target):
        raise FileExistsError(f'Already exists. Nothing will overwrite:\n{target}')


def exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError('Incomplete file. Try the recovery copy.')
    return data


def read_key(keys, ident):
    path = layout.lookup(keys, 'Keys', ident.hex() + '.key')
    try:
        return master.read(keys, ident)
    except FileNotFoundError:
        raise FileNotFoundError('Matching key unavailable. Check the key drive.') from None


def header(stream, keys, magic=V3):
    actual = exact(stream, len(magic))
    if BASE_FORMAT.get(actual, actual) != magic:
        raise ValueError('Unrecognized header. If damaged, use Recover.')
    ident = exact(stream, 16)
    length = exact(stream, 2)
    n = int.from_bytes(length, 'big')
    if not 25 <= n <= 2048:
        raise ValueError('Invalid file header.')
    aad = actual + ident + length
    cipher = AESGCM(read_key(keys, ident))
    meta = cipher.decrypt(bytes(12), exact(stream, n), aad)
    size = int.from_bytes(meta[:8], 'big')
    pair = None
    if actual in BASE_FORMAT:
        if len(meta) <= 24:
            raise ValueError('Incomplete archive header.')
        pair = valid_times(struct.unpack('>QQ', meta[8:24]))
    name = safe_name(meta[24 if pair else 8:].decode('utf-8'))
    return ident, name, size, cipher, aad, pair


def inspect_file(path, keys=KEY_DIR):
    path = Path(path)
    regular(path)
    with path.open('rb') as stream:
        magic = stream.read(len(V3))
        magic = BASE_FORMAT.get(magic, magic)
        if magic in (V3, FOLDER):
            stream.seek(0)
            ident, name, size, _, _, _ = header(stream, Path(keys), magic)
            return magic, name, size, ident.hex()
        if magic.startswith((b'ATHENALOCK', b'ATHENAFOLD')) and magic not in FORMATS:
            raise ValueError('Unknown or damaged FileLocker format.')
        return magic if magic in FORMATS else None, path.name, path.stat().st_size, None


def seal(source, output, name, size, ident, key, progress, magic=V3, pair=None):
    cipher = AESGCM(key)
    meta = struct.pack('>Q', size)
    if pair is not None:
        magic = TIMED[magic]
        meta += struct.pack('>QQ', *valid_times(pair))
    meta += name.encode('utf-8')
    aad = magic + ident + struct.pack('>H', len(meta) + 16)
    output.write(aad + cipher.encrypt(bytes(12), meta, aad))
    digest = hashlib.sha256()
    done = 0
    # Each new file gets its own random key. Record 0 is the metadata.
    for counter in range(1, (size + BLOCK - 1) // BLOCK + 1):
        block = exact(source, min(BLOCK, size - done))
        digest.update(block)
        output.write(cipher.encrypt(counter.to_bytes(12, 'big'), block, aad))
        done += len(block)
        progress(done, size)
    if source.read(1):
        raise ValueError('File grew during locking.')
    return digest.digest()


def unseal(source, keys, output=None, progress=QUIET, expected=None, magic=V3, metadata=None):
    ident, name, size, cipher, aad, pair = header(source, keys, magic)
    if metadata is not None:
        metadata['times'] = pair
    if expected and (ident.hex(), name, size) != expected:
        raise ValueError('Selected file changed.')
    digest = hashlib.sha256()
    done = 0
    for counter in range(1, (size + BLOCK - 1) // BLOCK + 1):
        record = exact(source, min(BLOCK, size - done) + 16)
        block = cipher.decrypt(counter.to_bytes(12, 'big'), record, aad)
        digest.update(block)
        if output is not None:
            output.write(block)
        done += len(block)
        progress(done, size)
    if source.read(1):
        raise ValueError('Unexpected trailing data. Try the recovery copy.')
    return digest.digest()


@contextmanager
def staging(folder):
    fd, name = tempfile.mkstemp(prefix='.athena-locker-', dir=folder)
    path = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            yield path, stream
    finally:
        if path.exists():
            path.chmod(stat.S_IREAD | stat.S_IWRITE)
            path.unlink()


def flush(stream):
    stream.flush()
    os.fsync(stream.fileno())
    stream.close()


def publish(temp, target, readonly=False):
    if readonly:
        temp.chmod(stat.S_IREAD)
    if os.name == 'nt':
        os.rename(temp, target)  # Windows rejects an existing destination.
    else:
        os.link(temp, target)
        temp.unlink()


def retire(source, before, replacement=None):
    unchanged(source, before)
    readonly = not before.st_mode & stat.S_IWRITE
    if readonly:
        source.chmod(before.st_mode | stat.S_IWRITE)
    try:
        if replacement is None:
            source.unlink()
        else:
            os.replace(replacement, source)
    except OSError:
        if readonly and source.exists():
            source.chmod(before.st_mode)
        raise


def verify(path, keys, expected, digest, magic=V3):
    with path.open('rb') as src:
        if unseal(src, keys, expected=expected, magic=magic) != digest:
            raise ValueError('Verification failed. Original retained.')


def check_target(target, keys):
    safe_name(target.name)
    if target.resolve().is_relative_to(keys.resolve()):
        raise ValueError('Keep files outside the key and recovery folder.')
    available(target)


def save_checked(temp, keys, key, expected, digest, recovery, magic=V3):
    encoded = master.encode(keys, bytes.fromhex(expected[0]), key)
    keyfile = layout.output(keys, 'Keys', expected[0] + '.key')
    with keyfile.open('xb') as f:
        f.write(encoded)
        flush(f)
    # Never discard a key on ambiguous failures, including power loss.
    verify(temp, keys, expected, digest, magic)
    if recovery:
        backup = layout.output(keys, 'Recovery', expected[0] + '.recovery')
        with staging(backup.parent) as (copy, dst):
            with temp.open('rb') as src:
                shutil.copyfileobj(src, dst, BLOCK)
            flush(dst)
            verify(copy, keys, expected, digest, magic)
            publish(copy, backup, True)


def lock_file(path, keys=KEY_DIR, recovery=False, progress=QUIET):
    source, keys = Path(path).absolute(), Path(keys).absolute()
    before = regular(source)
    check_source(source)
    if not keys.is_dir():
        raise FileNotFoundError('Reconnect the key drive.')
    if source.suffix.lower() in ('.locked', '.key', '.recovery') or inspect_file(source, keys)[0]:
        raise ValueError('Already locked or a reserved file type.')
    if not before.st_mode & stat.S_IWRITE:
        raise ValueError('The original is read-only. Choose a writable file.')
    target = source.with_name(safe_name(source.name) + '.locked')
    check_target(target, keys)
    ident, key = os.urandom(16), os.urandom(32)
    expected = (ident.hex(), source.name, before.st_size)
    with staging(source.parent) as (temp, out):
        with source.open('rb') as src:
            digest = seal(src, out, source.name, before.st_size, ident, key, progress, pair=times(stamp(before)))
        flush(out)
        unchanged(source, before)
        save_checked(temp, keys, key, expected, digest, recovery)
        unchanged(source, before)
        publish(temp, target, True)
        try:
            retire(source, before)
        except (OSError, ValueError) as error:
            raise RuntimeError(f'Lock incomplete. Check for a readable original. Verified encrypted file:\n{target}\n{error}') from error
    return target


def unlock_file(path, keys=KEY_DIR, *, password=None, recover_to=None, progress=QUIET, folder_to=None):
    source, keys = Path(path).absolute(), Path(keys).absolute()
    before = regular(source)
    magic, name, size, ident = inspect_file(source, keys)
    if not magic:
        raise ValueError('Unrecognized file. For a damaged wrapper use Recover.')
    recovery = recover_to is not None
    if not recovery:
        check_source(source)
    if recovery:
        if not ident or source != layout.lookup(keys, 'Recovery', ident + '.recovery'):
            raise ValueError('Select a matching recovery record.')
    elif source.resolve().is_relative_to(keys.resolve()):
        raise ValueError('Use Recover for files in the key folder.')
    if magic == FOLDER:
        from folders import restore_folder
        return restore_folder(source, before, keys, (ident, name, size),
                              recover_to or folder_to or source.parent, progress)
    if magic != V3:
        data = read_limited(source)
        if magic == MAGIC and not password:
            raise ValueError('Legacy password required.')
        plain = unlock_bytes(data, password) if magic == MAGIC else unlock_with_key(data, keys)
        with staging(source.parent) as (temp, out):
            out.write(plain)
            flush(out)
            retire(source, before, temp)
        return source
    target = (Path(recover_to).absolute() if recovery else source.parent) / name
    check_target(target, keys)
    expected = (ident, name, size)
    with staging(target.parent) as (temp, out):
        with source.open('rb') as src:
            metadata = {}
            digest = unseal(src, keys, out, progress, expected, metadata=metadata)
        flush(out)
        check = hashlib.sha256()
        with temp.open('rb') as f:
            for block in iter(lambda: f.read(BLOCK), b''):
                check.update(block)
        if check.digest() != digest:
            raise ValueError('Restore verification failed.')
        restore_times(temp, metadata['times'])
        unchanged(source, before)
        publish(temp, target)
        check_times(target, metadata['times'])
        if not recovery:
            try:
                retire(source, before)
            except (OSError, ValueError) as error:
                raise RuntimeError(f'Restored to {target}. Check the remaining locked file.\n{error}') from error
    return target
