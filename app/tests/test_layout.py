from pathlib import Path
from unittest.mock import patch
import hashlib
import shutil
import tempfile
import unittest
import layout, master, vault, locker, folders


class LayoutTests(unittest.TestCase):
    pwd = 'disposable key folder'
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(master.close)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / 'secret'
        self.root.mkdir()

    def populate(self):
        master.unlock(self.root, self.pwd, True)
        project = self.base / 'Project'
        project.mkdir()
        for i in range(3):
            (project / str(i)).write_bytes(bytes([i]))
        folders.lock_folder(project, self.root, True)
        master.close()
        flat = {}
        for kind in layout.KINDS:
            [record] = (self.root / kind).iterdir()
            flat[kind] = record.rename(self.root / record.name)
        return flat

    def test_flat_resume_and_recovery(self):
        flat = self.populate()
        hashes = {k:hashlib.sha256(p.read_bytes()).digest() for k,p in flat.items()}
        other = self.root / 'other.key'
        other.write_bytes(b'unrelated')
        with self.assertRaises(ValueError):
            master.unlock(self.root, 'wrong password')
        self.assertTrue(all(p.exists() for p in flat.values()))
        rename = Path.rename
        def interrupt(path, target):
            if path == flat['Recovery']:
                raise PermissionError('busy recovery')
            return rename(path,target)
        with patch.object(Path, 'rename', interrupt), self.assertRaises(PermissionError):
            master.unlock(self.root, self.pwd)
        self.assertTrue(flat['Recovery'].exists())
        self.assertFalse(flat['Keys'].exists())
        master.unlock(self.root, self.pwd)
        master.close()
        master.unlock(self.root, self.pwd)
        for kind,path in flat.items():
            self.assertFalse(path.exists())
            self.assertEqual(hashlib.sha256((self.root/kind/path.name).read_bytes()).digest(),hashes[kind])
        self.assertEqual(other.read_bytes(), b'unrelated')
        [(copy, _)] = locker.recovery_rows(self.root)
        out = self.base/'out'
        out.mkdir()
        restored = vault.unlock_file(copy, self.root, recover_to=out)
        self.assertEqual([(restored/str(i)).read_bytes() for i in range(3)], [bytes([i]) for i in range(3)])

    def test_conflict(self):
        flat = self.populate()
        path = flat['Recovery']
        duplicate = self.root/'Recovery'/path.name
        shutil.copyfile(path, duplicate)
        with self.assertRaisesRegex(ValueError,'Duplicate'):
            master.unlock(self.root, self.pwd)
        self.assertTrue(all(p.exists() for p in flat.values()))
        self.assertEqual(path.read_bytes(),duplicate.read_bytes())

    def test_missing_master(self):
        master.unlock(self.root, self.pwd, True)
        master.close()
        (self.root/master.HEADER).rename(self.base/'old')
        with self.assertRaisesRegex(ValueError,'missing'):
            master.setup_needed(self.root)

    def test_reserved_directory(self):
        (self.root/'Keys').write_text('user data')
        with self.assertRaises(ValueError):
            layout.organize(self.root)
        self.assertEqual((self.root/'Keys').read_text(),'user data')
