"""Windows user-scoped PIN envelope. The recovery code unlocks the master directly."""
import ctypes as ct
import os
import secrets
import re
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
import master

NAME = 'FileLocker.pin'
MAGIC = b'FL-PIN1'
V2 = b'FL-PIN2'


class Blob(ct.Structure):
    _fields_ = [('count', ct.c_uint32), ('data', ct.c_void_p)]


def dpapi(value, protect):
    api = ct.WinDLL('crypt32', use_last_error=True)
    kernel = ct.WinDLL('kernel32')
    fn = api.CryptProtectData if protect else api.CryptUnprotectData
    fn.argtypes = [ct.POINTER(Blob), ct.c_void_p, ct.c_void_p, ct.c_void_p,
                   ct.c_void_p, ct.c_uint32, ct.POINTER(Blob)]
    fn.restype = ct.c_int
    kernel.LocalFree.argtypes = [ct.c_void_p]
    kernel.LocalFree.restype = ct.c_void_p
    buf = ct.create_string_buffer(value)
    src = Blob(len(value), ct.addressof(buf))
    dst = Blob()
    if not fn(ct.byref(src), None, None, None, None, 1, ct.byref(dst)):
        raise OSError('Windows could not access this PIN. Use your recovery code or original Windows profile.')
    try:
        return ct.string_at(dst.data, dst.count)
    finally:
        kernel.LocalFree(dst.data)


def valid(pin):
    return pin.isascii() and pin.isdigit() and 6 <= len(pin) <= 12


def is_code(text):
    return bool(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{8}){3}', text))


def generate():
    random = secrets.token_hex(16)
    return '-'.join(random[i:i+8] for i in range(0, 32, 8))


def decode(pin, blob):
    data = dpapi(blob, False)
    if data.startswith(V2) and len(data) == len(V2)+76:
        salt = data[len(V2):len(V2)+16]
        try:
            return master.derive(pin, salt).decrypt(data[-60:-48], data[-48:], V2)
        except InvalidTag:
            raise ValueError('Incorrect PIN or damaged PIN record.') from None
    if not data.startswith(MAGIC) or len(data) != len(MAGIC)+79:
        raise ValueError('Damaged PIN record. Use your recovery code.')
    salt = data[len(MAGIC):len(MAGIC)+16]
    try:
        return master.derive(pin, salt).decrypt(data[-63:-51], data[-51:], MAGIC).decode('ascii')
    except InvalidTag:
        raise ValueError('Incorrect PIN or damaged PIN record.') from None


def enroll(root, pin, code, create=True):
    if not valid(pin):
        raise ValueError('Choose 6 to 12 digits.')
    path = Path(root) / NAME
    salt, nonce = os.urandom(16), os.urandom(12)
    payload = MAGIC + salt + nonce + master.derive(pin, salt).encrypt(nonce, code.encode('ascii'), MAGIC)
    blob = dpapi(payload, True)
    if decode(pin, blob) != code:
        raise ValueError('Windows PIN verification failed.')
    master.unlock(root, code, create=create)
    try:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            stage = Path(tmp) / NAME
            master.publish(stage, blob)
            if create:
                stage.rename(path)
            else:
                os.replace(stage, path)
    except Exception:
        master.close()
        raise


def set_pin(root, current, pin):
    if not valid(pin):
        raise ValueError('Choose 6 to 12 digits.')
    header, secret, _ = master.authorize(root, current)
    salt, nonce = os.urandom(16), os.urandom(12)
    blob = dpapi(V2 + salt + nonce + master.derive(pin, salt).encrypt(nonce, secret, V2), True)
    if decode(pin, blob) != secret:
        raise ValueError('PIN verification failed.')
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp) / NAME
        master.publish(stage, blob)
        if master.read_header(root) != header:
            raise ValueError('Key drive changed. Reopen FileLocker.')
        os.replace(stage, Path(root) / NAME)


def unlock(root, pin):
    master.close()
    path = Path(root) / NAME
    if not valid(pin):
        raise ValueError('Use 6 to 12 digits.')
    data = master.checked(path, range(1, 16385))
    value = decode(pin, data)
    if isinstance(value, bytes):
        master.unlock_credential(root, value)
    else:
        master.unlock(root, value)
