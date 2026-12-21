import os
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import master, location, vault


class Locations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(master.close)
        self.base = Path(tmp.name).resolve()
        env = patch.dict(os.environ, LOCALAPPDATA=str(self.base))
        env.start()
        self.addCleanup(env.stop)
        self.keys = self.base / 'clé'
        self.keys.mkdir()

    def test_fresh_and_reopen(self):
        with patch.object(location.messagebox, 'askyesno', return_value=True), patch.object(
                location.filedialog,'askdirectory',return_value=str(self.keys)):
            self.assertEqual(location.select(None),(self.keys, True))
        self.assertFalse(location.config().exists())
        password = 'synthetic phrase only'
        master.unlock(self.keys, password, True)
        location.remember(self.keys)
        self.assertNotIn(password,location.config().read_text())
        data = self.base / 'plain'
        data.write_bytes(b'personal data')
        archive = vault.lock_file(data,self.keys)
        master.close()
        self.assertEqual(location.select(None),(self.keys, False))
        moved = self.base / 'removable'
        self.keys.rename(moved)
        with patch.object(location.messagebox,'askokcancel',return_value=False):
            self.assertIsNone(location.select(None))
        self.assertFalse(self.keys.exists())
        with patch.object(location.messagebox,'askokcancel',return_value=True), patch.object(
                location.filedialog,'askdirectory',return_value=str(moved)):
            self.assertEqual(location.select(None),(moved,False))
        master.unlock(moved,password)
        self.assertEqual(vault.unlock_file(archive,moved).read_bytes(),b'personal data')

    def test_cancel(self):
        with patch.object(location.filedialog,'askdirectory',return_value=''):
            self.assertIsNone(location.select(None))
        self.assertFalse(location.config().exists())

    def test_wrong_directory(self):
        with self.assertRaises(FileNotFoundError):
            location.validate(self.keys)
        (self.keys/'user-file').touch()
        with self.assertRaises(ValueError):
            location.validate(self.keys,True)

    def test_unrelated_and_partial(self):
        (self.keys/'notes').write_bytes(b'original')
        with patch.object(location.messagebox, 'askyesno', return_value=True):
            child = self.keys/'FileLocker Keys'
            self.assertEqual(location.resolve_choice(self.keys,None),(child,True))
            master.unlock(child,'synthetic passphrase',True)
            master.close()
            self.assertEqual(location.resolve_choice(self.keys,None),(child,False))
            self.assertEqual(location.resolve_choice(child/'Backups',None),(child,False))
            self.assertEqual((self.keys/'notes').read_bytes(),b'original')
            (child/master.HEADER).unlink()
            with self.assertRaises(ValueError):
                location.resolve_choice(child,None)
            (child/master.HEADER).write_bytes(b'bad')
            with self.assertRaises(ValueError):
                location.resolve_choice(child,None)
            self.assertEqual((child/master.HEADER).read_bytes(),b'bad')

    def test_switch_cancelled(self):
        master.unlock(self.keys,'synthetic passphrase',True)
        location.remember(self.keys)
        with patch.object(location.filedialog,'askdirectory',return_value=''):
            self.assertIsNone(location.choose(None))
        self.assertEqual(location.select(None),(self.keys,False))
