"""Withdrawn Tk smoke tests. No use of the operator's key store."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import tkinter as tk
import unittest
from unittest.mock import patch
import locker
import vault
import folders


class WindowTests(unittest.TestCase):
    def test_help(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        with TemporaryDirectory() as store, patch.object(locker, 'KEY_DIR', Path(store)):
            app = locker.App(root)
            self.assertTrue(root.bind('<F1>'))
            for widget in root.winfo_children()[0].winfo_children():
                if 'text' in widget.keys():
                    self.assertNotIn(store, str(widget.cget('text')))
            for err in [OSError(2, 'missing',store), ValueError(store.upper()),
                        RuntimeError(repr(store)), ValueError(Path(store).as_posix())]:
                self.assertNotIn(Path(store).name.lower(), locker.describe(err).lower())
            app.help_button.invoke()
            panel = app.help_panel
            root.update()
            notebook = next(w for w in panel.winfo_children()[0].winfo_children()
                            if isinstance(w, locker.ttk.Notebook))
            self.assertEqual([notebook.tab(tab, 'text') for tab in notebook.tabs()], [name for name, _ in locker.help_topics()])
            for tab, (title, entries) in zip(notebook.tabs(),locker.help_topics()):
                notebook.select(tab)
                root.update()
                self.assertEqual(notebook.tab(tab, 'text'), title)
                text = next(w for w in root.nametowidget(tab).winfo_children() if isinstance(w, tk.Text))
                self.assertEqual(str(text['state']), 'disabled')
                self.assertNotIn(store, text.get('1.0','end'))
                for _, answer in entries:
                    self.assertIn(answer, text.get('1.0','end'))
            app.show_help()
            self.assertIs(panel,app.help_panel)
            panel.destroy()
            app.show_help()
            self.assertIsNot(panel,app.help_panel)
            self.assertFalse(list(Path(store).iterdir()))
            root.update()

    def test_security_buttons(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.addCleanup(locker.master.close)
        pwd = 'existing passphrase'
        new = 'new passphrase for test'
        with (TemporaryDirectory() as store, patch.object(locker, 'KEY_DIR', Path(store)),
              patch.object(locker.simpledialog, 'askstring', side_effect=[
                  pwd,'012345','012345','012345',pwd,new,new,new,new,'456789','456789','456789']),
              patch.object(locker.messagebox, 'askretrycancel', return_value=False),
              patch.object(locker.messagebox, 'showinfo') as info,
              patch.object(locker.messagebox, 'showerror') as error):
            locker.master.unlock(store, pwd, True)
            data, _ = locker.lock_with_key(b'example', store)
            app = locker.App(root)
            app.pin_button.invoke()
            locker.master.close()
            self.assertTrue(locker.authenticate(root))
            app.password_button.invoke()
            locker.master.close()
            with self.assertRaises(ValueError):
                locker.pinlock.unlock(store, '012345')
            self.assertTrue(locker.authenticate(root))
            app.pin_button.invoke()
            locker.master.close()
            self.assertTrue(locker.authenticate(root))
            self.assertEqual(locker.unlock_with_key(data, store), b'example')
            error.assert_not_called()
            self.assertEqual(info.call_count, 3)

    def test_recovery_export(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        code = locker.pinlock.generate()
        with TemporaryDirectory() as tmp:
            store = Path(tmp) / 'keys'
            store.mkdir()
            path = Path(tmp) / 'code.txt'
            with (patch.object(locker, 'KEY_DIR', store),
                  patch.object(locker.filedialog, 'asksaveasfilename',
                               side_effect=['',str(store/'unsafe.txt'),str(path),str(path)]) as picker,
                  patch.object(locker.messagebox, 'showerror') as error,
                  patch.object(locker.RecoveryDialog,'clipboard_clear'),
                  patch.object(locker.RecoveryDialog,'clipboard_append') as copied):
                results = []
                def exercise():
                    dialog = next(c for c in root.winfo_children() if isinstance(c,locker.RecoveryDialog))
                    dialog.withdraw()
                    try:
                        dialog.copy_code()
                        dialog.save_code()
                        results.append(not path.exists())
                        dialog.save_code()
                        results.append(not list(store.iterdir()))
                        dialog.save_code()
                        results.append(path.read_bytes()==code.encode('ascii'))
                        path.write_bytes(b'original')
                        dialog.save_code()
                        results.append(path.read_bytes()==b'original')
                    finally:
                        dialog.ok()
                root.after(100,exercise)
                dialog = locker.RecoveryDialog(root,code)
                self.assertTrue(dialog.result)
                copied.assert_called_once_with(code)
                names = [c.kwargs['initialfile'] for c in picker.call_args_list]
                self.assertEqual(len(set(names)), 4)
                for name in names:
                    self.assertRegex(name, r'^[0-9a-f]{24}[.]txt$')
                    self.assertNotIn(name[:-4], code.replace('-', ''))
                self.assertEqual(results,[True]*4)
                self.assertEqual(error.call_count,2)

    def test_pin_dialogs(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.addCleanup(locker.master.close)
        code = locker.pinlock.generate()
        with (TemporaryDirectory() as store, patch.object(locker, 'KEY_DIR', Path(store)),
              patch.object(locker.pinlock, 'generate', return_value=code),
              patch.object(locker,'RecoveryDialog',side_effect=[type('Cancel',(),{'result':None}),type('OK',(),{'result':True})]),
              patch.object(locker.simpledialog, 'askstring', side_effect=[
                  '012345','012345','012345','012345',
                  '999999','012345',code,'654321','654321','012345','654321']),
              patch.object(locker.messagebox, 'showinfo'),
              patch.object(locker.messagebox, 'askyesno', return_value=True),
              patch.object(locker.messagebox, 'askretrycancel', return_value=False)):
            data, _ = locker.lock_with_key(b'test', store)
            self.assertFalse(locker.authenticate(root))
            self.assertTrue(locker.master.setup_needed(store))
            self.assertTrue(locker.authenticate(root))
            locker.master.close()
            self.assertFalse(locker.authenticate(root))
            self.assertTrue(locker.authenticate(root))
            self.assertEqual(locker.unlock_with_key(data, store), b'test')
            locker.master.close()
            self.assertTrue(locker.authenticate(root))
            locker.master.close()
            self.assertFalse(locker.authenticate(root))
            self.assertTrue(locker.authenticate(root))
            self.assertEqual(locker.unlock_with_key(data, store), b'test')

    def test_master_dialogs(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.addCleanup(locker.master.close)
        password = 'disposable passphrase only'
        with (TemporaryDirectory() as store, patch.object(locker, 'KEY_DIR', Path(store)),
              patch.object(locker.simpledialog, 'askstring', side_effect=[None, password, password, 'wrong', password]),
              patch.object(locker.messagebox, 'showinfo'),
              patch.object(locker.messagebox, 'askretrycancel', return_value=False)):
            self.assertFalse(locker.authenticate(root))
            self.assertFalse(list(Path(store).iterdir()))
            self.assertTrue(locker.authenticate(root))
            locker.master.close()
            self.assertFalse(locker.authenticate(root))
            self.assertTrue(locker.authenticate(root))

    def test_controls(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        store = TemporaryDirectory()
        self.addCleanup(store.cleanup)
        key_patch = patch.object(locker, 'KEY_DIR', Path(store.name))
        key_patch.start()
        self.addCleanup(key_patch.stop)
        app = locker.App(root)
        errors = []
        root.report_callback_exception = lambda _, error, trace: errors.append(str(error))
        def wait():
            end = time.monotonic() + 10
            while app.busy and time.monotonic() < end:
                root.update()
                time.sleep(.01)
            self.assertFalse(app.busy)
            self.assertEqual(errors, [])
            self.assertTrue(all(b.instate(['!disabled']) for b in app.controls))

        with TemporaryDirectory() as folder:
            keys = Path(folder) / 'keys'
            keys.mkdir()
            source = Path(folder) / 'note.txt'
            source.write_bytes(b'test text')
            wrapper = Path(folder) / 'note.txt.locked'
            with (patch.object(locker.filedialog, 'askopenfilename') as pick,
                  patch.object(locker.messagebox, 'askyesno') as confirm,
                  patch.object(locker.messagebox, 'showinfo') as done,
                  patch.object(locker.messagebox, 'showerror', side_effect=lambda title,msg,**kw: errors.append(msg)),
                  patch.object(locker, 'lock_file', lambda path, store_arg, **kw: vault.lock_file(path, keys, **kw)),
                  patch.object(locker, 'unlock_file', lambda path, store_arg, **kw: vault.unlock_file(path, keys, **kw)),
                  patch.object(locker, 'inspect_file', lambda path, store_arg: vault.inspect_file(path, keys))):
                pick.return_value = str(source)
                confirm.return_value = False
                app.controls[0].invoke()
                self.assertEqual(list(keys.iterdir()), [])
                confirm.return_value = True
                app.controls[3].invoke()
                app.controls[0].invoke()
                wait()
                self.assertTrue(wrapper.exists())
                self.assertEqual(len(list(keys.rglob('*.recovery'))), 1)
                pick.return_value = str(wrapper)
                app.controls[1].invoke()
                wait()
                self.assertEqual(source.read_bytes(), b'test text')
                self.assertFalse(wrapper.exists())
                self.assertEqual(done.call_count, 2)
                tree = Path(folder) / 'Projects'
                tree.mkdir()
                (tree / 'a').write_bytes(b'hello')
                out = Path(folder) / 'restored'
                out.mkdir()
                with (patch.object(locker.filedialog, 'askdirectory', side_effect=['', str(tree), str(out)]),
                      patch.object(locker, 'lock_folder', lambda path, store_arg, **kw: folders.lock_folder(path, keys, **kw)),
                      patch.object(locker.saved, 'finish_folder') as finish):
                    confirm.side_effect = [True, False, True]
                    app.folder_button.invoke()
                    self.assertFalse(app.busy)
                    app.folder_button.invoke()
                    wait()
                    finish.assert_not_called()
                    self.assertEqual(app.selected().path, tree)
                    self.assertEqual(app.selected().state(), 'Both present')
                    self.assertEqual(confirm.call_args.args[0], 'Finish locking folder')
                    self.assertEqual(confirm.call_args.kwargs['default'], 'no')
                    self.assertTrue(tree.exists())
                    pick.return_value = str(tree) + '.folder.locked'
                    app.controls[1].invoke()
                    wait()
                    self.assertEqual((out / tree.name / 'a').read_bytes(), b'hello')
                    self.assertTrue(Path(pick.return_value).exists())
                with patch.object(locker.filedialog, 'askdirectory', return_value=str(out)):
                    confirm.side_effect = [True, True, True, True, True, True]
                    with patch.object(locker, 'lock_folder', lambda path, store_arg, **kw: folders.lock_folder(path, locker.KEY_DIR, **kw)):
                        app.folder_button.invoke()
                        wait()
                    self.assertEqual(app.selected().path, out)
                    app.refresh()
                    self.assertEqual(len(app.items), 2)
                    self.assertEqual(app.selected().state(), 'Locked')
                    app.toggle(False)
                    wait()
                    app.toggle(True)
                    wait()
                    self.assertEqual(confirm.call_args.args[0], 'Finish locking folder')
                    self.assertFalse(out.exists())
                    self.assertEqual(app.selected().state(), 'Locked')
                    app.toggle(False)
                    wait()
                    self.assertEqual((out / tree.name / 'a').read_bytes(), b'hello')
                    app.forget()
                    self.assertEqual([i.path for i in app.items], [tree])


class SwitchTests(unittest.TestCase):
    def test_two_real_stores(self):
        import os, master, location, saved
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.addCleanup(master.close)
        with TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            a,b = [Path(tmp).resolve()/x for x in ('a','b')]
            pa,pb = 'first test password','second test password'
            for store,password in ((b,pb),(a,pa)):
                store.mkdir()
                master.unlock(store,password,True)
                (store/'FileLocker.exe').touch()
                source = store.with_suffix('.txt')
                source.write_text(store.name)
                saved.remember(store,saved.register(source,False,store))
                vault.lock_file(source,store,recovery=True)
            location.remember(a)
            with patch.object(locker,'KEY_DIR',a), patch.object(location.filedialog,'askdirectory',side_effect=[str(b),str(b),str(a)]), patch.object(locker.simpledialog,'askstring',side_effect=[pa,pb,pa]), patch.object(locker.messagebox,'askretrycancel',return_value=False), patch.object(locker.messagebox,'showerror',side_effect=AssertionError), patch.object(locker.messagebox,'askyesno',side_effect=AssertionError):
                app = locker.App(root)
                for store in (a,b,a):
                    with patch.object(locker.App,'refresh',autospec=True,side_effect=locker.App.refresh) as refresh:
                        app.change_store()
                        if refresh.called:
                            app = refresh.call_args.args[0]
                    self.assertEqual(locker.KEY_DIR,store)
                    self.assertEqual(location.select(root),(store,False))
                    self.assertIsNotNone(master.active(store))
                    self.assertEqual([item.path for item in app.items],[store.with_suffix('.txt')])
                    self.assertEqual(len(list(locker.recovery_rows(store))),1)


if __name__ == '__main__':
    unittest.main()


