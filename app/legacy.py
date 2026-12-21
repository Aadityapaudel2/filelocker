"""Compatibility helpers for v1 and v2 files."""
import os
import master
import layout
import stat
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'ATHENALOCK1\x00'
KEY_MAGIC = b'ATHENALOCK2\x00'
KEY_DIR = None  # chosen at startup
MAX_BYTES = 64 * 1024 * 1024


def key_for(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))


def replace_file(path, data, read_only=False):
    # Write beside the original first, then replace it only after the write succeeds.
    folder = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix='.athena-locker-', dir=folder)
    original_mode = os.stat(path).st_mode
    changed_mode = False
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if read_only:
            os.chmod(temporary, stat.S_IREAD)
        if not original_mode & stat.S_IWRITE:
            os.chmod(path, original_mode | stat.S_IWRITE)
            changed_mode = True
        os.replace(temporary, path)
        changed_mode = False
    finally:
        if changed_mode and os.path.exists(path):
            os.chmod(path, original_mode)
        if os.path.exists(temporary):
            os.chmod(temporary, stat.S_IREAD | stat.S_IWRITE)
            os.unlink(temporary)


def lock_bytes(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    return header + AESGCM(key_for(password, salt)).encrypt(nonce, data, header)


def unlock_bytes(data, password):
    hlen = len(MAGIC) + 28
    if len(data) < hlen + 16 or not data.startswith(MAGIC):
        raise ValueError('Not a valid Athena File Locker file.')
    salt = data[len(MAGIC):len(MAGIC)+16]
    nonce = data[len(MAGIC)+16:hlen]
    return AESGCM(key_for(password, salt)).decrypt(nonce, data[hlen:], data[:hlen])


def lock_with_key(data, key_dir=KEY_DIR):
    if not os.path.isdir(key_dir):
        raise FileNotFoundError('Key folder is unavailable.')
    key_id, nonce, key = os.urandom(16), os.urandom(12), os.urandom(32)
    key_path = str(layout.output(key_dir, 'Keys', key_id.hex() + '.key'))
    header = KEY_MAGIC + key_id + nonce
    encrypted = header + AESGCM(key).encrypt(nonce, data, header)
    encoded = master.encode(key_dir, key_id, key)
    with open(key_path, 'xb') as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    return encrypted, key_path


def unlock_with_key(data, key_dir=KEY_DIR):
    hlen = len(KEY_MAGIC) + 28
    if len(data) < hlen + 16 or not data.startswith(KEY_MAGIC):
        raise ValueError('Not a valid key-based File Locker file.')
    key_id = data[len(KEY_MAGIC):len(KEY_MAGIC)+16]
    nonce = data[len(KEY_MAGIC)+16:hlen]
    key = master.read(key_dir, key_id)
    return AESGCM(key).decrypt(nonce, data[hlen:], data[:hlen])


def read_limited(path):
    with open(path, 'rb') as f:
        data = f.read(MAX_BYTES + 1025)
    if len(data) > MAX_BYTES + 1024:
        raise ValueError('Legacy format supports files up to 64 MiB.')
    return data


