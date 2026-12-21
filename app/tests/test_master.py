import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
import folders, legacy, master, vault


class MasterTests(unittest.TestCase):
    password = 'synthetic test passphrase only'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(master.close)
        self.base = Path(temp.name).resolve()
        self.keys = self.base / 'keys'
        self.keys.mkdir()

    def test_migrate_restore_restart(self):
        old, old_path = legacy.lock_with_key(b'old', self.keys)
        raw = Path(old_path).read_bytes()
        old_path = Path(old_path).rename(self.keys / Path(old_path).name)
        tree = self.base / 'work'
        tree.mkdir()
        (tree / 'memo').write_bytes(b'folder')
        receipt = folders.lock_folder(tree, self.keys, recovery=True)
        master.unlock(self.keys, self.password, create=True)
        self.assertTrue(all(p.stat().st_size > 32 for p in self.keys.rglob('*.key')))
        self.assertNotIn(raw, next(self.keys.rglob('*.zip')).read_bytes())
        with zipfile.ZipFile(next(self.keys.rglob('*.zip'))) as z:
            self.assertEqual(z.read(old_path.name), (self.keys/'Keys'/old_path.name).read_bytes())
        file = self.base / 'new'
        file.write_bytes(b'new')
        wrapper = vault.lock_file(file, self.keys)
        self.assertTrue(all(p.stat().st_size > 32 for p in self.keys.rglob('*.key')))
        master.close()
        with self.assertRaises(ValueError):
            vault.unlock_file(wrapper, self.keys)
        with self.assertRaises(ValueError):
            master.unlock(self.keys, 'wrong')
        master.unlock(self.keys, self.password)
        self.assertEqual(legacy.unlock_with_key(old, self.keys), b'old')
        self.assertEqual(vault.unlock_file(wrapper, self.keys).read_bytes(), b'new')
        for n, source in enumerate([receipt.target, next(self.keys.rglob('*.recovery'))]):
            out = self.base / str(n)
            out.mkdir()
            got = vault.unlock_file(source, self.keys, **({'recover_to': out} if n else {'folder_to': out}))
            self.assertEqual((got / 'memo').read_bytes(), b'folder')

    def test_change(self):
        master.unlock(self.keys, self.password, True)
        data, _ = legacy.lock_with_key(b'old file', self.keys)
        new = 'more than sixteen characters'
        before = {p:p.read_bytes() for p in self.keys.rglob("*") if p.is_file()}
        with self.assertRaises(ValueError):
            master.change_password(self.keys, 'wrong', new)
        with patch.object(master.os, 'replace', side_effect=OSError('busy')), self.assertRaises(OSError):
            master.change_password(self.keys, self.password, new)
        self.assertTrue(all(p.read_bytes()==b for p,b in before.items()))
        master.change_password(self.keys, self.password, new)
        self.assertTrue(all(p.read_bytes()==b for p,b in before.items() if p.name != master.HEADER))
        self.assertEqual(legacy.unlock_with_key(data, self.keys), b'old file')
        master.close()
        with self.assertRaises(ValueError):
            master.unlock(self.keys, self.password)
        master.unlock(self.keys, new)
        master.change_password(self.keys, new, new+'again')
        master.close()
        master.unlock(self.keys, new+'again')
        self.assertEqual(legacy.unlock_with_key(data, self.keys), b'old file')

    def test_resume(self):
        data = [legacy.lock_with_key(bytes([n]), self.keys)[0] for n in range(3)]
        publish = master.publish
        def interrupt(path, value, previous=None):
            if previous and sum(p.stat().st_size > 32 for p in self.keys.rglob('*.key')) == 1:
                raise OSError('interruption')
            publish(path, value, previous)
        with patch.object(master,'publish',interrupt), self.assertRaises(OSError):
            master.unlock(self.keys, self.password, True)
        self.assertTrue(next(self.keys.rglob('*.zip')).exists())
        master.unlock(self.keys, self.password)
        self.assertEqual([legacy.unlock_with_key(x, self.keys) for x in data], [bytes([n]) for n in range(3)])

    def test_tamper(self):
        master.unlock(self.keys, self.password, True)
        a, b = [Path(legacy.lock_with_key(b'data', self.keys)[1]) for _ in range(2)]
        a.write_bytes(b.read_bytes())
        master.close()
        with self.assertRaises(ValueError):
            master.unlock(self.keys, self.password)
        with self.assertRaises(ValueError):
            master.active(self.keys)
        (self.keys / master.HEADER).rename(self.base / 'missing')
        with self.assertRaises(ValueError):
            master.setup_needed(self.keys)
