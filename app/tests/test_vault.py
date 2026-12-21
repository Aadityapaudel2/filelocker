import os
import hashlib
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
import locker
import vault


class VaultTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.keys = self.root / 'keys'
        self.keys.mkdir()
        self.file = self.root / 'Athéna 2.final.txt'
        self.plain = b'\0Athena test\r\n\xff'
        self.file.write_bytes(self.plain)

    def lock(self, **kwargs):
        return vault.lock_file(self.file, self.keys, **kwargs)

    def unlock(self, path, **kwargs):
        return vault.unlock_file(path, self.keys, **kwargs)

    def test_one_file_cycle(self):
        wrapper = self.lock()
        self.assertEqual(wrapper.name, self.file.name + '.locked')
        self.assertFalse(self.file.exists())
        self.assertFalse(wrapper.stat().st_mode & stat.S_IWRITE)
        self.assertNotIn(self.plain, wrapper.read_bytes())
        self.assertEqual(len(list((self.keys/'Keys').glob('*.key'))), 1)
        self.assertEqual(self.unlock(wrapper), self.file)
        self.assertEqual(self.file.read_bytes(), self.plain)
        self.assertEqual(set(self.root.iterdir()), {self.keys, self.file})

    def test_empty_and_block_boundaries(self):
        for size in (0, 1, vault.BLOCK-1, vault.BLOCK, vault.BLOCK+1):
            self.file.write_bytes(bytes(size))
            self.assertEqual(self.unlock(self.lock()).read_bytes(), bytes(size))

    def test_large_file_after_restart(self):
        with self.file.open('wb') as out:
            for _ in range(80):
                out.write(os.urandom(1024*1024))
        def digest():
            h = hashlib.sha256()
            with self.file.open('rb') as src:
                for block in iter(lambda: src.read(65536), b''):
                    h.update(block)
            return h.digest()
        original = digest()
        wrapper = self.lock()
        subprocess.run([sys.executable, '-B', '-c', 'import vault,sys;vault.unlock_file(*sys.argv[1:])',
                        str(wrapper), str(self.keys)], check=True, cwd=Path(__file__).parent.parent)
        self.assertEqual(digest(), original)

    def test_moved_and_renamed_copy(self):
        wrapper = self.lock()
        folder = self.root / 'away'
        folder.mkdir()
        copy = folder / 'renamed'
        shutil.copyfile(wrapper, copy)
        self.assertEqual(self.unlock(copy), folder / self.file.name)
        self.assertEqual((folder / self.file.name).read_bytes(), self.plain)
        self.assertEqual(self.unlock(wrapper).read_bytes(), self.plain)

    def test_recover_after_edit_and_deletion(self):
        wrapper = self.lock(recovery=True)
        [(backup, label)] = list(locker.recovery_rows(self.keys))
        self.assertIn(self.file.name, label)
        self.assertEqual(wrapper.read_bytes(), backup.read_bytes())
        wrapper.chmod(stat.S_IWRITE | stat.S_IREAD)
        wrapper.write_bytes(b'editor destroyed header')
        with self.assertRaises(ValueError):
            self.unlock(wrapper)
        self.assertEqual(self.unlock(backup, recover_to=self.root).read_bytes(), self.plain)
        self.assertEqual(wrapper.read_bytes(), b'editor destroyed header')
        self.file.unlink()
        wrapper.unlink()
        self.assertEqual(self.unlock(backup, recover_to=self.root).read_bytes(), self.plain)
        self.assertTrue(backup.exists())
        with self.assertRaises(FileExistsError):
            self.unlock(backup, recover_to=self.root)

    def test_recovery_retained_after_unlock(self):
        self.unlock(self.lock(recovery=True))
        [(backup, _)] = locker.recovery_rows(self.keys)
        with self.assertRaises(ValueError):
            self.unlock(backup)
        self.assertTrue(backup.exists())

    def test_tampering_and_truncation(self):
        self.file.write_bytes(bytes(vault.BLOCK+19))
        wrapper = self.lock()
        wrapper.chmod(stat.S_IWRITE | stat.S_IREAD)
        data = wrapper.read_bytes()
        for damaged in [data+b'abc', data[:-1], data[:17], data[:31]+bytes([data[31]^1])+data[32:],
                        data[:-1]+bytes([data[-1]^1])]:
            wrapper.write_bytes(damaged)
            with self.assertRaises((InvalidTag, ValueError)):
                self.unlock(wrapper)
            self.assertFalse(self.file.exists())
            self.assertFalse(list(self.root.glob('.athena-locker-*')))
            self.assertEqual(wrapper.read_bytes(), damaged)

    def test_missing_wrong_key(self):
        wrapper = self.lock()
        key = next(self.keys.rglob('*.key'))
        saved = key.read_bytes()
        key.unlink()
        with self.assertRaises(FileNotFoundError):
            self.unlock(wrapper)
        key.write_bytes(os.urandom(32))
        with self.assertRaises(InvalidTag):
            self.unlock(wrapper)
        key.write_bytes(saved)
        self.assertEqual(self.unlock(wrapper).read_bytes(), self.plain)

    def test_no_clobber(self):
        other = self.file.with_name(self.file.name+'.locked')
        other.write_bytes(b'other')
        with self.assertRaises(FileExistsError):
            self.lock()
        self.assertEqual(other.read_bytes(), b'other')
        other.unlink()
        wrapper = self.lock()
        self.file.write_bytes(b'changed')
        with self.assertRaises(FileExistsError):
            self.unlock(wrapper)
        self.assertEqual(self.file.read_bytes(), b'changed')
        self.assertTrue(wrapper.exists())

    def test_source_changed(self):
        with self.assertRaises(ValueError):
            self.lock(progress=lambda *_: self.file.write_bytes(b'concurrent edit'))
        self.assertEqual(self.file.read_bytes(), b'concurrent edit')

    def test_failed_backup(self):
        with patch('vault.shutil.copyfileobj',side_effect=OSError('full')):
            with self.assertRaises(OSError):
                self.lock(recovery=True)
        self.assertEqual(self.file.read_bytes(), self.plain)
        self.assertFalse(list(self.keys.rglob('*.recovery')))
        self.assertFalse(list(self.root.rglob('.athena-locker-*')))

    def test_failure_before_publication(self):
        for target in ('vault.os.fsync','vault.verify','vault.publish'):
            with patch(target, side_effect=OSError('failed')):
                with self.assertRaises(OSError):
                    self.lock()
            self.assertEqual(self.file.read_bytes(), self.plain)
            self.assertEqual(set(self.root.iterdir()), {self.keys, self.file})

    def test_failure_after_publication(self):
        with patch('vault.retire',side_effect=PermissionError('busy')):
            with self.assertRaisesRegex(RuntimeError,'incomplete'):
                self.lock()
        self.assertEqual(self.file.read_bytes(), self.plain)
        self.file.unlink()
        self.assertEqual(self.unlock(next(self.root.glob('*.locked'))).read_bytes(), self.plain)

    def test_links_and_bad_names(self):
        for name in ('..','../a',r'C:\outside','aux.txt','a:stream','file.'):
            with self.assertRaises(ValueError):
                vault.safe_name(name)
        os.link(self.file,self.root/'another')
        with self.assertRaises(ValueError):
            self.lock()

    def test_reserved_locations(self):
        item = self.keys/'note'
        item.write_bytes(b'x')
        with self.assertRaises(ValueError):
            vault.lock_file(item,self.keys)
        with self.assertRaises(FileNotFoundError):
            vault.lock_file(self.file,self.root/'missing')
        with self.assertRaises(ValueError):
            vault.lock_file(self.lock(), self.keys)

    def test_v1_and_v2(self):
        for data in (locker.lock_bytes(self.plain,'old'),locker.lock_with_key(self.plain,str(self.keys))[0]):
            self.file.write_bytes(data)
            self.assertEqual(self.unlock(self.file,password='old').read_bytes(),self.plain)

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_named_stream_is_preserved(self):
        stream = Path(str(self.file) + ':extra')
        stream.write_bytes(b'separate')
        with self.assertRaisesRegex(ValueError,'extra Windows'):
            self.lock()
        self.assertEqual(stream.read_bytes(), b'separate')
        self.assertEqual(self.file.read_bytes(), self.plain)

    def test_prevent_self_lock(self):
        with self.assertRaisesRegex(ValueError, 'itself'):
            vault.check_source(Path(vault.__file__))

    def test_same_name_two_versions(self):
        first = self.lock(recovery=True)
        self.unlock(first)
        self.file.write_bytes(b'later')
        self.unlock(self.lock(recovery=True))
        original = self.file.read_bytes()
        self.assertEqual(original,b'later')
        copies = list(locker.recovery_rows(self.keys))
        self.assertEqual(len(copies), 2)
        recovered = set()
        for index,(copy,_) in enumerate(copies):
            dest = self.root / str(index)
            dest.mkdir()
            recovered.add(self.unlock(copy, recover_to=dest).read_bytes())
        self.assertEqual(recovered,{b'later',self.plain})
