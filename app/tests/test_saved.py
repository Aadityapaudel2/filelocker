from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import saved
import vault


class SavedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.keys = self.base / 'keys'
        self.keys.mkdir()
        self.tree = self.base / 'Work'
        self.tree.mkdir()
        self.note = self.tree / 'item'
        self.note.write_bytes(b'first')

    def cycle(self, folder):
        path = self.tree if folder else self.note
        item = saved.register(path, folder, self.keys)
        saved.write(self.keys, [item])
        for data in (b'first', b'edited'):
            self.note.write_bytes(data)
            [item] = saved.read(self.keys)
            result = item.lock(self.keys, recovery=True)
            if folder:
                saved.finish_folder(result)
            self.assertFalse(path.exists())
            [item] = saved.read(self.keys)
            self.assertEqual(item.state(), 'Locked')
            self.assertEqual(saved.register(item.archive, False, self.keys), item)
            self.assertEqual(item.unlock(self.keys), path)
            self.assertEqual(self.note.read_bytes(), data)
            self.assertFalse(item.archive.exists())
        saved.write(self.keys, [])
        self.assertTrue(self.note.exists())
        self.assertEqual(len(list(self.keys.rglob('*.recovery'))), 2)

    def test_files(self):
        self.cycle(False)

    def test_folders(self):
        self.cycle(True)

    def test_changed(self):
        item = saved.register(self.tree, True, self.keys)
        receipt = item.lock(self.keys)
        self.note.write_bytes(b'new edit')
        with self.assertRaises(ValueError):
            saved.finish_folder(receipt)
        self.assertEqual(self.note.read_bytes(), b'new edit')
        self.assertEqual(item.state(), 'Both present')
        with self.assertRaises(ValueError):
            item.unlock(self.keys)

    def test_missing_key(self):
        item = saved.register(self.tree, True, self.keys)
        receipt = item.lock(self.keys)
        next(self.keys.rglob('*.key')).rename(self.base / 'detached')
        with self.assertRaises(FileNotFoundError):
            saved.finish_folder(receipt)
        self.assertTrue(self.note.exists())

    def test_failure_during_restore(self):
        item = saved.register(self.tree, True, self.keys)
        saved.finish_folder(item.lock(self.keys))
        with patch.object(vault, 'flush', side_effect=OSError('disk full')), self.assertRaises(OSError):
            item.unlock(self.keys)
        self.assertTrue(item.archive.exists())
        self.assertFalse(self.tree.exists())
        item.unlock(self.keys)
        self.assertEqual(self.note.read_bytes(), b'first')

    def test_bad_archive(self):
        item = saved.register(self.tree, True, self.keys)
        receipt = item.lock(self.keys)
        item.archive.rename(self.base / 'old')
        item.archive.write_bytes(b'wrong')
        with self.assertRaises(ValueError):
            saved.finish_folder(receipt)
        self.assertTrue(self.note.exists())
