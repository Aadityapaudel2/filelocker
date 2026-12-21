import unittest
import tempfile
import stat
from pathlib import Path
from cryptography.exceptions import InvalidTag
import locker

class LockerTests(unittest.TestCase):
    def test_roundtrip_and_integrity(self):
        for original in (b'', b'Athena test\x00'):
            locked = locker.lock_bytes(original, 'test passphrase')
            self.assertEqual(locker.unlock_bytes(locked, 'test passphrase'), original)
            with self.assertRaises(InvalidTag):
                locker.unlock_bytes(locked, 'wrong password')
            damaged = locked[:-1] + bytes([locked[-1] ^ 1])
            with self.assertRaises(InvalidTag):
                locker.unlock_bytes(damaged, 'test passphrase')

    def test_in_place_cycle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'athena.txt'
            original = b'Private test content\x00'
            path.write_bytes(original)
            locker.replace_file(str(path), locker.lock_bytes(path.read_bytes(), 'passphrase'))
            encrypted = path.read_bytes()
            self.assertTrue(encrypted.startswith(locker.MAGIC))
            self.assertNotEqual(encrypted, original)
            with self.assertRaises(InvalidTag):
                locker.unlock_bytes(encrypted, 'wrong')
            self.assertEqual(path.read_bytes(), encrypted)
            locker.replace_file(str(path), locker.unlock_bytes(encrypted, 'passphrase'))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual([p.name for p in Path(directory).iterdir()], ['athena.txt'])

    def test_automatic_key_and_readonly(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            keys = root / 'keys'
            keys.mkdir()
            path = root / 'athena.txt'
            original = b'private experiment'
            path.write_bytes(original)
            encrypted, key_path = locker.lock_with_key(original, str(keys))
            locker.replace_file(str(path), encrypted, read_only=True)
            self.assertFalse(path.stat().st_mode & stat.S_IWRITE)
            self.assertEqual(len(Path(key_path).read_bytes()), 32)
            self.assertEqual(locker.unlock_with_key(path.read_bytes(), str(keys)), original)
            damaged = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
            with self.assertRaises(InvalidTag):
                locker.unlock_with_key(damaged, str(keys))
            locker.replace_file(str(path), original)
            self.assertTrue(path.stat().st_mode & stat.S_IWRITE)
            self.assertEqual(path.read_bytes(), original)

if __name__ == '__main__':
    unittest.main()
