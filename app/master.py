"""Local session and resumable migration for FileLocker data keys."""
from pathlib import Path
import os
import layout
import stat
import tempfile
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

HEADER = 'FileLocker.master'
MAGIC = b'FL-SCRYPT-1'
V2 = b'FL-SCRYPT-2'
WRAPPED = b'FL-KEY-1'
_session = None


def close():
    global _session
    _session = None


def checked(path, sizes):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
            info.st_size not in sizes):
        raise ValueError(f'Invalid key store file: {path.name}')
    return path.read_bytes()


def credential(password, salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode('utf8'))


def derive(password, salt):
    return AESGCM(credential(password, salt))


def wrap(cipher, ident, key):
    if len(key) != 32:
        raise ValueError('Invalid key length.')
    nonce = os.urandom(12)
    return WRAPPED + nonce + cipher.encrypt(nonce, key, WRAPPED + ident)


def unwrap(cipher, ident, data):
    if not data.startswith(WRAPPED) or len(data) != len(WRAPPED)+60:
        raise ValueError('Invalid encrypted key.')
    return cipher.decrypt(data[len(WRAPPED):][:12], data[-48:], WRAPPED + ident)


def publish(path, value, previous=None):
    with tempfile.TemporaryDirectory(dir=path.parent, prefix='.key-stage-') as tmp:
        stage = Path(tmp) / 'new'
        with stage.open('xb') as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        if stage.read_bytes() != value:
            raise OSError('Key write verification failed.')
        if previous is None:
            stage.rename(path)  # Windows refuses collisions
        else:
            if checked(path, {len(previous)}) != previous:
                raise ValueError('Key changed during setup.')
            os.replace(stage, path)
        if path.read_bytes() != value:
            raise OSError('Key verification failed. Keep the setup backup.')


def paths(root):
    return layout.records(root, 'Keys')


def setup_needed(root):
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError('Reconnect the drive and check the FileLocker key directory.')
    if os.path.lexists(root / HEADER):
        return False
    if layout.records(root, 'Backups') or any(p.stat().st_size != 32 for p in paths(root)):
        raise ValueError('Master record missing. Restore FileLocker.master from your matching setup backup.')
    return True


def migrate(root, header, cipher):
    # Validate every existing record before changing any old key.
    old = {}
    entries = {HEADER: header}
    for path in paths(root):
        ident = bytes.fromhex(path.stem)
        data = checked(path, {32, len(WRAPPED)+60})
        if len(data) == 32:
            if data.startswith(WRAPPED):
                raise ValueError('Truncated encrypted key. Check your backup.')
            old[path] = data
            entries[path.name] = wrap(cipher, ident, data)
            if unwrap(cipher, ident, entries[path.name]) != data:
                raise ValueError('Key encryption verification failed.')
        else:
            unwrap(cipher, ident, data)
            entries[path.name] = data
    if not old and layout.records(root, 'Backups'):
        return
    backup = layout.output(root, 'Backups', 'FileLocker-setup-' + os.urandom(8).hex() + '.zip')
    with backup.open('xb') as f:
        with zipfile.ZipFile(f, 'w') as archive:
            for name, value in entries.items():
                archive.writestr(name, value)
        f.flush()
        os.fsync(f.fileno())
    with zipfile.ZipFile(backup) as archive:
        if any(archive.read(name) != value for name, value in entries.items()):
            raise ValueError('Setup backup verification failed.')
    for path, data in old.items():
        publish(path, entries[path.name], data)


def read_header(root):
    header = checked(Path(root) / HEADER, {len(MAGIC)+44, len(V2)+76})
    if not ((header.startswith(MAGIC) and len(header) == len(MAGIC)+44) or
            (header.startswith(V2) and len(header) == len(V2)+76)):
        raise ValueError('Unknown master record.')
    return header


def salt_of(header):
    return header[len(MAGIC):len(MAGIC)+16]


def data_secret(header, secret):
    prefix = header[:len(MAGIC)+16]
    payload = header[len(prefix):]
    try:
        raw = AESGCM(secret).decrypt(payload[:12], payload[12:], prefix)
    except InvalidTag:
        raise ValueError('Incorrect credential or damaged master record.') from None
    return raw if header.startswith(V2) else secret


def authorize(root, password):
    if active(root) is None:
        raise ValueError('Unlock FileLocker first.')
    header = _session[1]
    secret = credential(password, salt_of(header))
    raw = data_secret(header, secret)
    return header, secret, raw


def change_password(root, current, new):
    global _session
    if len(new.strip()) < 16 or new == current:
        raise ValueError('Use a different passphrase of at least 16 characters.')
    old, _, raw = authorize(root, current)
    root = Path(root).resolve(strict=True)
    prefix = V2 + os.urandom(16)
    nonce = os.urandom(12)
    new_header = prefix + nonce + derive(new, salt_of(prefix)).encrypt(nonce, raw, prefix)
    if data_secret(new_header, credential(new, salt_of(new_header))) != raw:
        raise ValueError('Passphrase verification failed.')
    cipher = AESGCM(raw)
    for path in paths(root):
        unwrap(cipher, bytes.fromhex(path.stem), checked(path, {len(WRAPPED)+60}))
    publish(root / HEADER, new_header, old)
    _session = root, new_header, cipher


def unlock(root, password, create=False):
    close()
    root = Path(root).resolve(strict=True)
    path = root / HEADER
    if create:
        if len(password.strip()) < 16:
            raise ValueError('Use at least 16 characters.')
        if not setup_needed(root):
            raise ValueError('Master passphrase already set.')
        salt, nonce = os.urandom(16), os.urandom(12)
        cipher = derive(password, salt)
        prefix = MAGIC + salt
        publish(path, prefix + nonce + cipher.encrypt(nonce, b'', prefix))
    header = read_header(root)
    unlock_credential(root, credential(password, salt_of(header)))


def unlock_credential(root, secret):
    global _session
    close()
    root = Path(root).resolve(strict=True)
    header = read_header(root)
    cipher = AESGCM(data_secret(header, secret))
    try:
        migrate(root, header, cipher)
        layout.organize(root)
    except InvalidTag:
        raise ValueError('An encrypted key failed verification. Check your key backup.') from None
    _session = root, header, cipher


def active(root):
    root = Path(root).resolve()
    if _session and root == _session[0]:
        if checked(root / HEADER, {len(_session[1])}) != _session[1]:
            raise ValueError('Key drive changed. Reopen FileLocker.')
        return _session[2]
    if (_session and root != _session[0]) or os.path.lexists(root / HEADER):
        raise ValueError('Unlock FileLocker with your master passphrase first.')
    return None  # compatibility for isolated, unconfigured legacy stores


def encode(root, ident, key):
    cipher = active(root)
    return wrap(cipher, ident, key) if cipher else key


def read(root, ident):
    cipher = active(root)
    path = layout.lookup(root, 'Keys', ident.hex() + '.key')
    data = checked(path, {len(WRAPPED)+60} if cipher else {32})
    return unwrap(cipher, ident, data) if cipher else data


def switch(root, authenticate):
    """Keep the previous session available if the modal sign-in is cancelled."""
    global _session
    previous = _session
    close()
    committed = False
    try:
        if not authenticate():
            return False
        if active(root) is None:
            raise ValueError('Sign in to the selected key folder first.')
        committed = True
        return True
    finally:
        if not committed:
            _session = previous
