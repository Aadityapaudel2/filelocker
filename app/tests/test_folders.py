import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
import folders
import locker
import vault as v


class FolderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.tree = self.base / 'Résumé'
        self.keys = self.base / 'keys'
        self.out = self.base / 'out'
        for d in (self.tree, self.keys, self.out):
            d.mkdir()
        self.note = self.tree / 'private-note.txt'
        self.note.write_bytes(b'confidential message')

    def lock(self, **kwargs):
        return folders.lock_folder(self.tree, self.keys, **kwargs)

    def test_nested(self):
        sub = self.tree / '深' / 'b'
        sub.mkdir(parents=True)
        (sub / 'empty').mkdir()
        (sub / 'zero').touch()
        data = os.urandom(v.BLOCK + 111)
        (sub / 'binary').write_bytes(data)
        r = self.lock()
        r.recheck()
        self.assertEqual(r.count, 3)
        self.assertEqual(len(list((self.keys/'Keys').glob('*.key'))), 1)
        raw = r.target.read_bytes()
        self.assertNotIn(self.note.name.encode(), raw)
        self.assertNotIn(self.note.read_bytes(), raw)
        renamed = self.base / 'moved'
        shutil.copyfile(r.target, renamed)
        restored = v.unlock_file(renamed, self.keys, folder_to=self.out)
        self.assertEqual(restored.name, self.tree.name)
        result = restored / sub.relative_to(self.tree)
        self.assertTrue((result / 'empty').is_dir())
        self.assertEqual((result / 'zero').read_bytes(), b'')
        self.assertEqual((result / 'binary').read_bytes(), data)
        self.assertTrue(renamed.exists())

    def test_empty(self):
        self.note.rename(self.base / 'note')
        r = self.lock()
        self.tree.rename(self.base / 'original')
        self.assertEqual(v.unlock_file(r.target, self.keys), self.tree)
        self.assertEqual(list(self.tree.iterdir()), [])

    def test_recovery(self):
        r = self.lock(recovery=True)
        [(backup, label)] = locker.recovery_rows(self.keys)
        self.assertIn('Folder', label)
        r.target.rename(self.base / 'unavailable')
        restored = v.unlock_file(backup, self.keys, recover_to=self.out)
        self.assertEqual((restored / self.note.name).read_bytes(), self.note.read_bytes())
        self.assertTrue(backup.exists())

    def test_collisions(self):
        r = self.lock()
        with self.assertRaises(FileExistsError):
            self.lock()
        with self.assertRaises(FileExistsError):
            v.unlock_file(r.target, self.keys)
        self.assertEqual(self.note.read_bytes(), b'confidential message')

    def test_missing_or_wrong_key(self):
        r = self.lock()
        key = next(self.keys.rglob('*.key'))
        key.rename(self.base / 'saved')
        with self.assertRaises((ValueError, OSError)):
            v.unlock_file(r.target, self.keys, folder_to=self.out)
        key.write_bytes(os.urandom(32))
        with self.assertRaises((ValueError, InvalidTag)):
            v.unlock_file(r.target, self.keys, folder_to=self.out)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_damaged_late_record(self):
        self.note.write_bytes(b'a' * (v.BLOCK + 32))
        raw = bytearray(self.lock().target.read_bytes())
        raw[-1] ^= 1
        copy = self.base / 'bad'
        for content in (raw, raw[:-15]):
            copy.write_bytes(content)
            with self.assertRaises((ValueError, InvalidTag)):
                v.unlock_file(copy, self.keys, folder_to=self.out)
            self.assertEqual(list(self.out.iterdir()), [])

    def test_mutation(self):
        with self.assertRaises(ValueError):
            self.lock(progress=lambda *_: (self.tree / 'new').touch())
        self.assertFalse(list(self.base.glob('*.locked')))
        r = self.lock()
        self.note.write_bytes(b'new version')
        with self.assertRaises(ValueError):
            r.recheck()

    def test_interruption(self):
        with patch.object(v, 'flush', side_effect=OSError('disk full')), self.assertRaises(OSError):
            self.lock()
        self.assertEqual(self.note.read_bytes(), b'confidential message')
        self.assertEqual(set(self.base.iterdir()), {self.keys, self.tree, self.out})

    def test_key_directory(self):
        with self.assertRaises(ValueError):
            folders.lock_folder(self.base, self.keys)

    def test_hardlink(self):
        os.link(self.note, self.base / 'second')
        with self.assertRaises(ValueError):
            self.lock()

    def test_invalid_index(self):
        for rows in ([['../a',0]], [['C:/file',0]], [['a\\b',0]], [['/a',0]],
                     [['a',0],['A',0]], [['a',0],['a/b',0]], [['a',1]],
                     [['a',False]], [['nul',0]], [['a:b',0]], [['a',-1]]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                folders.parse_index(json.dumps(rows).encode(), 0)
