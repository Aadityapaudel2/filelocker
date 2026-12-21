"""Windows modification and creation times, including non-round FILETIME ticks."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import folders
import saved
import vault as v


def snapshot(path):
    paths = [path] + list(path.rglob('*')) if path.is_dir() else [path]
    result = {}
    for p in paths:
        s = p.stat()
        result[p.relative_to(path)] = (getattr(s, 'st_birthtime_ns', s.st_ctime_ns), s.st_mtime_ns,
                                       hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None)
    return result


@unittest.skipUnless(os.name == 'nt', 'Windows FILETIME')
class TimeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.keys = self.root / 'keys'
        self.keys.mkdir()
        self.tree = self.root / 'project'
        self.tree.mkdir()
        (self.tree / 'sub' / 'empty').mkdir(parents=True)
        self.note = self.tree / 'sub' / 'note.bin'
        self.note.write_bytes(os.urandom(12345))
        (self.tree / 'zero').touch()
        for i, path in enumerate([self.tree, *self.tree.rglob('*')]):
            v.restore_times(path, (130000000001234567+i, 132000000007654321+i))

    def cycle(self, path, is_folder):
        item = saved.register(path, is_folder, self.keys)
        before = snapshot(path)
        for n in range(2):
            result = item.lock(self.keys, recovery=(n == 0))
            if is_folder:
                saved.finish_folder(result)
            self.assertEqual(item.unlock(self.keys), path)
            self.assertEqual(before, snapshot(path))
        out = self.root / 'recover'
        out.mkdir()
        copy = next(self.keys.rglob('*.recovery'))
        restored = v.unlock_file(copy, self.keys, recover_to=out)
        self.assertEqual(snapshot(restored), before)

    def test_file(self):
        self.cycle(self.note, False)

    def test_tree(self):
        self.cycle(self.tree, True)

    def test_failed_restore(self):
        for path in (self.note, self.tree):
            item = saved.register(path, path.is_dir(), self.keys)
            result = item.lock(self.keys)
            if item.folder:
                saved.finish_folder(result)
            with patch.object(v, 'restore_times', side_effect=OSError('unavailable')), self.assertRaises(OSError):
                item.unlock(self.keys)
            self.assertFalse(path.exists())
            self.assertTrue(item.archive.exists())
            item.unlock(self.keys)

    def test_old_formats(self):
        import io
        data = self.note.read_bytes()
        for folder in (False, True):
            name = 'old-folder' if folder else 'old-file'
            magic = v.FOLDER if folder else v.V3
            payload = data
            if folder:
                index = json.dumps([['note',len(data)]]).encode()
                payload = len(index).to_bytes(8,'big') + index + data
            key, ident = os.urandom(32), os.urandom(16)
            (self.keys / (ident.hex()+'.key')).write_bytes(key)
            wrapper = self.root / (name+'.locked')
            with wrapper.open('xb') as out:
                v.seal(io.BytesIO(payload),out,name,len(payload),ident,key,v.QUIET,magic)
            path = v.unlock_file(wrapper, self.keys)
            self.assertEqual((path/'note' if folder else path).read_bytes(),data)

    def test_bad_time(self):
        for x in [False, -1, 0, 2**63, 'oops']:
            with self.assertRaises(ValueError):
                folders.parse_index(json.dumps([['item',0,x,1]]).encode(),0,True)
