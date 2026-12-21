"""Windows desktop interface for a single selected file."""
import os
from datetime import datetime
from pathlib import Path
from queue import SimpleQueue, Empty
from threading import Thread
import tkinter as tk
from tkinter import filedialog, simpledialog, messagebox, ttk

from cryptography.exceptions import InvalidTag
from legacy import (MAGIC, KEY_MAGIC, KEY_DIR, lock_bytes, unlock_bytes, replace_file,
                    lock_with_key, unlock_with_key)
from vault import FOLDER, V3, inspect_file, lock_file, unlock_file, regular, unchanged
from folders import Receipt, lock_folder
import saved
import master
import layout
import pinlock
import location


def describe(error):
    if getattr(error, 'winerror', None) == 87:
        return 'Windows rejected a parameter (87). Check the drive and path. If it repeats, report the action and drive format.'
    if isinstance(error, InvalidTag):
        return 'Authentication failed. Check the key or legacy password. If the file was edited, use Recover.'
    if isinstance(error, OSError) and error.filename:
        return error.strerror or 'File access failed. Check the drive and permissions.'
    message = str(error)
    if KEY_DIR:
        def normalize(value):
            return value.replace('/', '\\').replace('\\\\', '\\').casefold()
        if normalize(str(KEY_DIR)) in normalize(message):
            return 'Cannot access a required key record. Check the drive, matching key and permissions.'
    return message


def recovery_rows(keys):
    keys = Path(keys)
    if not keys.is_dir():
        raise FileNotFoundError('Reconnect the key drive.')
    for file in layout.records(keys, 'Recovery'):
        try:
            magic, name, size, ident = inspect_file(file, keys)
            if magic not in (V3, FOLDER) or file.stem != ident:
                raise ValueError('Unexpected recovery file.')
            when = datetime.fromtimestamp(file.stat().st_mtime).strftime('%Y-%m-%d %H:%M')
            kind = 'Folder' if magic == FOLDER else 'File'
            yield file, f'{when}   {kind}   {name}   ({size:,} bytes)   {ident[:8]}'
        except (ValueError, OSError, InvalidTag):
            yield None, f'Unavailable key or damaged header  ·  {file.name}'


def help_topics():
    return [
        ('Start here', [
            ('1   Try something you can afford to lose.', 'Make a folder with a copy of one photo. Open the photo first. Keep the real one somewhere safe.'),
            ('2   Add folder…', 'Under Saved items, choose your practice folder. The row says Unlocked. Adding a path only saves a shortcut.'),
            ('3   Want a second way back?', 'Tick Keep an encrypted recovery copy before locking. This uses extra space in the key folder. Keep a separate backup offline too.'),
            ('4   Lock selected', 'Select the row. Close open files. Check both paths before you confirm. For a folder, wait for verification. Yes permanently removes the original. No leaves it readable beside the archive.'),
            ('5   Check the result.', 'Look for Locked in Saved items. UNLOCKED at the top means you signed in. The row tells you about your files.'),
            ('6   Unlock selected', 'This restores the saved path and removes the archive after verification. Open the photo again. Try Recover if you kept a recovery copy.'),
        ]),
        ('Agent safety', [
            ('Before you hand over the keyboard', 'Let your agent work in a separate folder. Give it only the files it needs. Close open documents and lock sensitive folders first.'),
            ('What can it still see?', 'Names, paths, sizes and other readable copies may give things away. An agent can still read unlocked files, open documents and exports.'),
            ('What if it deletes the archive?', 'Write access can let an agent erase encrypted files too. Keep independent backups of your files and the full key folder offline. Test a restore.'),
            ('Take the keys with you.', 'Once verification finishes, close FileLocker and safely eject the key drive. Keep the recovery code separate. End agent access before reconnecting.'),
            ('One important limit', 'An agent controlling your Windows account may capture passwords or alter software. Use a separate, restricted environment for untrusted work.'),
        ]),
        ('Lock & unlock', [
            ('first time? try a throwaway file.', 'Lock it. Unlock it. Open it. Now try the important stuff.'),
            ('where did my file go?', 'Lock file makes a .locked file beside the original. Once verified, the original is removed. Unlock brings it back and removes the locked copy.'),
            ('what about a whole folder?', 'Lock folder packs everything into one .folder.locked archive. After verification, Yes permanently removes the original. No leaves it readable.'),
            ('two ways to get a folder back', 'Unlock keeps the archive. Unlock selected restores to the saved path and removes the archive. Neither merges folders.'),
            ('will my dates change?', 'New locks keep creation and modification dates on NTFS. Older archives have no dates. Use the updated app on both PCs.'),
            ('60 GB folder? leave room.', 'Allow another 60 GB plus overhead. Close editors and let verification finish. Links and cloud placeholders can stop a lock.'),
            ('one last thing', 'Closing FileLocker ends your session. Anything you unlocked stays readable until you lock it again.'),
        ]),
        ('Saved items', [
            ('same project every day?', 'Use Add file / archive or Add folder once. Lock folder also saves the path for you.'),
            ('then it’s two buttons', 'Pick the row. Lock selected when you’re done. Unlock selected when you’re back.'),
            ('“both present”', 'The original and archive are both there. Keep both for now. Use Unlock to restore elsewhere and compare before removing anything.'),
            ('“missing”', 'Check the drive and the original path. Hit Refresh. If you moved the archive, open it with Unlock.'),
            ('can I forget a path?', 'Yep. Forget path drops the bookmark. Your files, keys and recovery copies stay put.'),
        ]),
        ('Recovery', [
            ('should I tick that box?', 'If losing the file would ruin your day, yes. Tick it before locking. It saves a full encrypted copy in your key folder, even after you unlock.'),
            ('deleted the .locked file?', 'Hit Recover. Pick the name and date, then Restore to folder. Choose an empty destination outside the key folder. The backup stays put.'),
            ('nothing listed?', 'Check the key folder. A .key alone can’t bring back deleted data. You need the archive or a matching .recovery copy.'),
            ('new laptop? take the whole key folder.', 'Copy it and any .locked files you still need. Keep your passphrase or recovery code separate. Your Windows PIN may stay behind.'),
            ('on the new PC', 'Run FileLocker.exe. Select the copied folder containing FileLocker.master. Sign in, then hit Recover.'),
        ]),
        ('Keys & PIN', [
            ('where are my keys?', 'Switch key folder opens another store right away. Sign in to see its saved items. Cancel to stay here.'),
            ('what goes where?', 'Keys holds the keys. Recovery holds the extra copies you asked for. Backups holds setup snapshots. Keep the whole folder together.'),
            ('what do I back up?', 'The entire key folder, offline. Update that backup after new locks or credential changes. The setup ZIP only covers keys from that day.'),
            ('PIN for everyday use', 'Set / change PIN takes 6–12 digits. Confirm with your passphrase or recovery code. Forgot the PIN? Sign in with that fallback.'),
            ('about that recovery code', 'PIN setup shows it once. Copy it into a password manager or save the .txt separately. Anyone with the code and key folder can get in.'),
            ('changing your passphrase?', 'Change passphrase replaces your old login and disables the PIN. Set a new PIN afterward. Older backups still use older credentials.'),
            ('how does it work?', 'Each lock gets a random key. AES-256-GCM protects the contents. Archive names and saved paths are still visible.'),
        ]),
    ]


class App:
    def __init__(self, root):
        self.root = root
        root.title('FileLocker · Files and folders')
        root.minsize(500, 300)
        self.busy = False
        self.recovery = tk.BooleanVar()
        self.status = tk.StringVar(value='Unlock accepts both file and folder archives.')
        frame = ttk.Frame(root, padding=24)
        frame.pack(fill='both', expand=True)
        heading = ttk.Frame(frame)
        heading.pack(fill='x')
        ttk.Label(heading, text='FileLocker', font=('Segoe UI', 22, 'bold')).pack(side='left')
        self.pin_button = ttk.Button(heading, text='Set / change PIN…', command=lambda: self.security(True))
        self.pin_button.pack(side='right')
        self.password_button = ttk.Button(heading, text='Change passphrase…', command=lambda: self.security(False))
        self.password_button.pack(side='right', padx=6)
        ttk.Label(frame, text='UNLOCKED   /   Close FileLocker to end this session', foreground='#17657a').pack(anchor='w')
        row = ttk.Frame(frame)
        row.pack(fill='x', pady=(20, 12))
        self.controls = []
        self.folder_button = ttk.Button(row, text='Lock folder…', command=self.select_folder, padding=8)
        self.folder_button.pack(side='left', expand=True, fill='x')
        for title, action in [('Lock file…', lambda: self.select(True)), ('Unlock…', lambda: self.select(False)),
                              ('Recover…', self.recover)]:
            button = ttk.Button(row, text=title, command=action, padding=8)
            button.pack(side='left', expand=True, fill='x')
            self.controls.append(button)
        option = ttk.Checkbutton(frame, text='Keep an encrypted recovery copy in the key folder when locking',
                                 variable=self.recovery)
        option.pack(anchor='w')
        self.controls.append(option)
        self.controls.append(self.folder_button)
        self.controls.extend([self.pin_button, self.password_button])
        choose = ttk.Button(frame, text='Switch key folder', command=self.change_store)
        choose.pack(anchor='w')
        self.controls.append(choose)
        ttk.Label(frame, text='Allow space for a full copy. Recovery copies remain after unlock.').pack(anchor='w')
        self.bar = ttk.Progressbar(frame, maximum=100)
        self.bar.pack(fill='x', pady=(20, 8))
        ttk.Label(frame, textvariable=self.status, wraplength=470).pack(anchor='w')
        self.items = []
        tools = ttk.Frame(frame)
        tools.pack(fill='x', pady=(16, 6))
        ttk.Label(tools, text='Saved items', font=('Segoe UI', 11, 'bold')).pack(side='left')
        for title, command in [('Refresh', self.refresh), ('Add folder…', lambda: self.add(True)),
                               ('Add file / archive…', lambda: self.add(False))]:
            button = ttk.Button(tools, text=title, command=command)
            button.pack(side='right')
            self.controls.append(button)
        self.listing = ttk.Treeview(frame, columns=('state','kind','path'), show='headings',
                                    height=5, selectmode='browse')
        for col, label, width in [('state','State',110), ('kind','Type',64), ('path','Original path',410)]:
            self.listing.heading(col, text=label)
            self.listing.column(col, width=width, stretch=col == 'path')
        self.listing.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(frame, orient='horizontal', command=self.listing.xview)
        self.listing.configure(xscrollcommand=scroll.set)
        scroll.pack(fill='x')
        buttons = ttk.Frame(frame)
        buttons.pack(fill='x', pady=(6,0))
        self.help_button = ttk.Button(buttons, text='Help  ·  F1', command=self.show_help)
        self.help_button.pack(side='right')
        root.bind('<F1>', self.show_help)
        for title, command in [('Lock selected', lambda: self.toggle(True)),
                               ('Unlock selected', lambda: self.toggle(False)), ('Forget path', self.forget)]:
            button = ttk.Button(buttons, text=title, command=command)
            button.pack(side='left')
            self.controls.append(button)
        self.refresh()
        root.protocol('WM_DELETE_WINDOW', self.close)

    def change_store(self):
        global KEY_DIR
        if self.busy:
            return
        selection = location.choose(self.root)
        if not selection:
            return
        folder, new = selection
        if folder == KEY_DIR:
            self.status.set('That key folder is already open.')
            return
        try:
            if not master.switch(folder, lambda: authenticate(self.root, new, folder)):
                return
        except (ValueError, OSError) as error:
            return messagebox.showerror('Cannot switch', describe(error), parent=self.root)
        KEY_DIR = folder
        for widget in self.root.winfo_children():
            widget.destroy()
        App(self.root)
        save_location(self.root)

    def show_help(self, event=None):
        panel = getattr(self, 'help_panel', None)
        if panel is not None and panel.winfo_exists():
            panel.deiconify()
            panel.lift()
            panel.focus_set()
            return
        panel = self.help_panel = tk.Toplevel(self.root)
        panel.title('FileLocker · Help')
        panel.transient(self.root)
        panel.bind('<Escape>', lambda _: panel.destroy())
        box = ttk.Frame(panel, padding=14)
        box.pack(fill='both', expand=True)
        tabs = ttk.Notebook(box)
        tabs.pack(fill='both', expand=True)
        for title, entries in help_topics():
            page = ttk.Frame(tabs, padding=6)
            tabs.add(page, text=title)
            text = tk.Text(page, font=('Segoe UI', 10), wrap='word', width=66, height=22,
                           relief='flat', padx=14, pady=6, background='#f8fbfc',
                           foreground='#233747', cursor='arrow')
            scroll = ttk.Scrollbar(page, command=text.yview)
            scroll.pack(side='right', fill='y')
            text.configure(yscrollcommand=scroll.set)
            text.pack(fill='both', expand=True)
            text.tag_configure('question', font=('Segoe UI', 10, 'bold'), foreground='#11667a',
                               spacing1=9, spacing3=2)
            for question, answer in entries:
                text.insert('end', question + '\n', 'question')
                text.insert('end', answer + '\n')
            text.configure(state='disabled')
        ttk.Button(box, text='Close', command=panel.destroy).pack(anchor='e', pady=(10, 0))
        panel.update_idletasks()
        panel.geometry(f'{min(panel.winfo_reqwidth(), int(panel.winfo_screenwidth()*.92))}x'
                       f'{min(panel.winfo_reqheight(), int(panel.winfo_screenheight()*.82))}')
        tabs.focus_set()

    def security(self, pin):
        title = 'Set / change PIN' if pin else 'Change passphrase'
        current = simpledialog.askstring(title, 'Confirm your current master passphrase or recovery code.',
                                         show='*', parent=self.root)
        if current is None:
            return
        try:
            if pin:
                new = confirm_pin(self.root)
                if new is None:
                    return
                pinlock.set_pin(KEY_DIR, current, new)
                detail = 'Use the PIN next time. Keep your current passphrase or recovery code as a fallback.'
            else:
                new = simpledialog.askstring(title, 'New passphrase (at least 16 characters).\n'
                    'This disables the current PIN and replaces the current passphrase or recovery code.\n'
                    'Keep older credentials for older backups.', show='*', parent=self.root)
                if new is None:
                    return
                repeat = simpledialog.askstring(title, 'Confirm the new passphrase. Save a copy somewhere safe.',
                                                show='*', parent=self.root)
                if repeat is None:
                    return
                if repeat != new:
                    raise ValueError('New passphrases did not match.')
                master.change_password(KEY_DIR, current, new)
                detail = ('Passphrase changed. Set a new PIN if desired. Back up the updated key directory. '
                          'Prior backups can still unlock data with the old credentials.')
            messagebox.showinfo(title, detail, parent=self.root)
        except (ValueError, OSError, InvalidTag) as error:
            messagebox.showerror(title, describe(error), parent=self.root)

    def selected(self):
        ids = self.listing.selection()
        return self.items[int(ids[0])] if ids else None

    def refresh(self, focus=None):
        focus = focus or self.selected()
        self.listing.delete(*self.listing.get_children())
        self.items = []
        try:
            self.items = saved.read(KEY_DIR)
            for index, item in enumerate(self.items):
                self.listing.insert('', 'end', iid=str(index),
                                    values=(item.state(), 'Folder' if item.folder else 'File', str(item.path)))
                if item == focus:
                    self.listing.selection_set(str(index))
                    self.listing.see(str(index))
        except Exception as error:
            self.status.set('Saved items unavailable. ' + describe(error))

    def add(self, folder):
        path = (filedialog.askdirectory(mustexist=True, parent=self.root) if folder else
                filedialog.askopenfilename(parent=self.root))
        if not path:
            return
        try:
            item = saved.register(path, folder, KEY_DIR)
            saved.remember(KEY_DIR, item)
            self.refresh(item)
            self.status.set('Saved path in the key folder. Select a row to lock or unlock it.')
        except Exception as error:
            messagebox.showerror('Save path', describe(error), parent=self.root)

    def forget(self):
        item = self.selected()
        if item:
            try:
                saved.write(KEY_DIR, [i for i in saved.read(KEY_DIR) if i != item])
                self.refresh()
                self.status.set('Path forgotten. Files and keys kept.')
            except Exception as error:
                messagebox.showerror('Forget path', describe(error), parent=self.root)

    def toggle(self, locking):
        item = self.selected()
        if not item:
            return messagebox.showinfo('Saved items', 'Select a saved item first.', parent=self.root)
        try:
            item.check(KEY_DIR, 'Unlocked' if locking else 'Locked')
        except Exception as error:
            self.refresh()
            return messagebox.showerror('Saved items', describe(error), parent=self.root)
        keep = self.recovery.get()
        title = 'Lock selected' if locking else 'Unlock selected'
        if locking:
            detail = ('Save a recovery copy in the key folder.' if keep else 'No recovery copy selected.')
            detail += (' You will confirm original removal after verification.' if item.folder else
                       ' The original file will be removed after verification.')
        else:
            detail = 'Restore the original path and remove the encrypted wrapper after verification.'
        if messagebox.askyesno(title, f'{item.path}\n\nArchive: {item.archive}\n\n{detail}\n'
                               'Close all editors first.', default='no', parent=self.root):
            self.start(title, lambda progress: (item.lock(KEY_DIR, keep, progress) if locking else
                                                item.unlock(KEY_DIR, progress)))

    def close(self):
        if self.busy:
            messagebox.showinfo('FileLocker', 'Please wait for verification to finish.', parent=self.root)
        else:
            self.root.destroy()

    def select_folder(self):
        selected = filedialog.askdirectory(title='Lock one folder', mustexist=True, parent=self.root)
        if not selected:
            return
        path = Path(selected)
        if not path.name:
            return messagebox.showerror('Lock folder', 'Choose a folder below the drive root.', parent=self.root)
        keep = self.recovery.get()
        backup = 'An encrypted recovery copy will also be saved in the key folder.' if keep else 'No recovery copy selected.'
        if messagebox.askyesno('Lock folder',
                f'Encrypt everything in {path}?\n\nArchive: {path}.folder.locked\n\n{backup} '
                'The folder path will be saved in the key folder automatically.\n\nClose editors first. The original stays readable until you '
                'choose what to do with it after verification.', default='no', parent=self.root):
            self.start('Lock folder', lambda progress: lock_folder(path, KEY_DIR, recovery=keep, progress=progress))

    def select(self, locking):
        title = 'Lock' if locking else 'Unlock'
        selected = filedialog.askopenfilename(title='Lock one file' if locking else 'Unlock a file or folder archive', parent=self.root)
        if not selected:
            return
        path = Path(selected)
        try:
            before = regular(path)
            magic, name, size, _ = inspect_file(path, KEY_DIR)
            if locking and magic:
                raise ValueError('This file is already locked.')
            if not locking and not magic:
                raise ValueError('No recognizable lock. If the file was edited, try Recover.')
            password = None
            folder_to = None
            keep = self.recovery.get()
            if locking:
                dest = path.with_name(name + '.locked')
                detail = ('Keep an additional encrypted copy in the key folder.' if keep else
                          'No recovery copy. Damage or deletion can permanently lose the file.')
                detail += '\nKeep the matching key in the key folder safe.'
            else:
                dest = path.with_name(name)
                detail = 'Restore the original contents. The selected wrapper will be replaced.'
                if magic == FOLDER:
                    title = 'Unlock folder'
                    if dest.exists():
                        folder_to = filedialog.askdirectory(title=f'{name} exists. Choose another parent folder',
                                                            mustexist=True, parent=self.root)
                        if not folder_to:
                            return
                        dest = Path(folder_to) / name
                    detail = 'The encrypted archive stays in place. Existing folders will never be merged.'
                if magic == MAGIC:
                    password = simpledialog.askstring('Unlock legacy file', 'Original password:',
                                                      show='*', parent=self.root)
                    if password is None:
                        return
            if not messagebox.askyesno(title,
                    f'{title} {path}?\n\nResult: {dest}\n\n{detail}\nClose other editors before proceeding.',
                    default='no', parent=self.root):
                return

            def job(progress):
                unchanged(path, before)
                if locking:
                    return lock_file(path, KEY_DIR, recovery=keep, progress=progress)
                return unlock_file(path, KEY_DIR, password=password, progress=progress, folder_to=folder_to)
            self.start(title, job)
        except Exception as error:
            messagebox.showerror(title, describe(error), parent=self.root)

    def recover(self):
        try:
            rows = sorted(recovery_rows(KEY_DIR), key=lambda row: row[1], reverse=True)
        except (OSError, ValueError) as error:
            return messagebox.showerror('Recover', describe(error), parent=self.root)
        if not rows:
            return messagebox.showinfo('Recover', 'No saved recovery copies in the key folder.', parent=self.root)
        dialog = tk.Toplevel(self.root)
        dialog.title('Recover a file or folder')
        dialog.transient(self.root)
        dialog.grab_set()
        ttk.Label(dialog, text='Choose a saved version. The recovery copy stays in the key folder.', padding=12).pack()
        items = tk.Listbox(dialog, width=88, height=12, exportselection=False)
        items.pack(padx=12, fill='both', expand=True)
        for _, label in rows:
            items.insert('end', label)

        def restore():
            if not items.curselection():
                return
            file, label = rows[items.curselection()[0]]
            if not file:
                return messagebox.showerror('Unavailable', label, parent=dialog)
            folder = filedialog.askdirectory(title='Choose a restore folder', mustexist=True, parent=dialog)
            if folder and messagebox.askyesno('Recover', f'Restore {label}\ninto {folder}?\nExisting files will be preserved.',
                                              parent=dialog):
                dialog.destroy()
                self.start('Recover', lambda progress: unlock_file(file, KEY_DIR, recover_to=folder, progress=progress))

        ttk.Button(dialog, text='Restore to folder…', command=restore).pack(pady=12)

    def start(self, action, job):
        self.busy = True
        self.bar['value'] = 0
        self.status.set(action + ' in progress…')
        for button in self.controls:
            button.state(['disabled'])
        events = SimpleQueue()

        def worker():
            try:
                result = job(lambda done, size: events.put(('progress', done * 100 / size)))
                events.put(('done', result))
            except Exception as error:
                events.put(('error', describe(error)))

        def tick():
            while True:
                try:
                    kind, value = events.get_nowait()
                except Empty:
                    self.root.after(75, tick)
                    return
                if kind == 'progress':
                    self.bar['value'] = value
                    self.status.set(f'{action} · {value:.0f}%' if value < 100 else 'Verifying and finishing…')
                    continue
                self.busy = False
                self.refresh()
                for button in self.controls:
                    button.state(['!disabled'])
                if kind == 'error':
                    self.bar['value'] = 0
                    self.status.set(action + ' did not complete. Check the file before retrying.')
                    messagebox.showerror(action, value, parent=self.root)
                elif isinstance(value, Receipt):
                    self.bar['value'] = 100
                    item = saved.Item(value.source, True)
                    try:
                        saved.remember(KEY_DIR, item)
                    except Exception as error:
                        self.status.set('Archive verified. Original kept. Could not save path.')
                        messagebox.showerror('Saved items', f'Archive verified at {value.target}\n'
                                             f'Both copies kept. Could not save path.\n{describe(error)}',
                                             parent=self.root)
                        return
                    self.refresh(item)
                    self.status.set('Verified archive saved. Original folder remains readable.')
                    if messagebox.askyesno('Finish locking folder',
                            f'Verified {value.count:,} files in\n{value.target}\n\n'
                            f'Permanently remove the readable original folder and its contents?\n{value.source}\n\n'
                            'Yes rechecks the archive and removes the original permanently. Keep the encryption key safe.\n'
                            'No keeps both copies.', default='no', parent=self.root):
                        self.start('Finish lock', lambda progress: saved.finish_folder(value, progress))
                else:
                    self.bar['value'] = 100
                    self.status.set(f'{action} complete · {value.name}')
                    messagebox.showinfo(action + ' complete', str(value), parent=self.root)
                return

        Thread(target=worker, daemon=False).start()
        tick()


def save_code_file(filename, code, key_dir):
    """Write only a new, separate text file, never an existing backup."""
    target = Path(filename)
    if (target.suffix.lower() != '.txt' or ':' in target.name or
            target.resolve().is_relative_to(Path(key_dir).resolve())):
        raise ValueError('Choose a new .txt file outside your key folder.')
    try:
        with target.open('xb') as out:
            out.write(code.encode('ascii'))
            out.flush()
            os.fsync(out.fileno())
    except FileExistsError:
        raise ValueError('That file already exists. Choose another filename.') from None
    if target.read_bytes() != code.encode('ascii'):
        raise OSError('Could not verify the saved code. Choose another file.')


class RecoveryDialog(simpledialog.Dialog):
    def __init__(self, parent, code, folder=None):
        self.folder = folder if folder is not None else KEY_DIR
        self.code = code
        super().__init__(parent, 'Save your recovery code')

    def body(self, frame):
        body = ttk.Frame(frame, padding=(16, 10))
        body.pack(fill='both', expand=True)
        ttk.Label(body, text='Keep this code somewhere safe', font=('Segoe UI', 14, 'bold')).pack(anchor='w')
        ttk.Label(body, text='Use it if you forget your PIN or move to another computer.').pack(anchor='w')
        field = ttk.Entry(body, font=('Consolas', 13), width=40, justify='center')
        field.insert(0, self.code)
        field.configure(state='readonly')
        field.pack(fill='x', pady=12, ipady=6)
        actions = ttk.Frame(body)
        actions.pack(fill='x')
        ttk.Button(actions, text='Copy code', command=self.copy_code).pack(side='left')
        ttk.Button(actions, text='Save as .txt?', command=self.save_code).pack(side='left', padx=8)
        self.status = tk.StringVar(value='Anyone with this code and your keys can unlock your files.')
        ttk.Label(body, textvariable=self.status, wraplength=445).pack(anchor='w', pady=(12, 5))
        ttk.Label(body, text='Text files are readable. Store yours separately from your keys.\n'
                  'Clipboard history may keep a copy.').pack(anchor='w')
        return field

    def copy_code(self):
        try:
            self.clipboard_clear()
            self.clipboard_append(self.code)
            self.status.set('Copied. Paste it into your password manager before continuing.')
        except tk.TclError:
            self.status.set('Clipboard unavailable. Try Save as .txt instead.')

    def save_code(self):
        filename = filedialog.asksaveasfilename(parent=self, title='Save recovery code separately',
            initialfile=os.urandom(12).hex() + '.txt', defaultextension='.txt',
            filetypes=[('Text file', '*.txt')], confirmoverwrite=False)
        if not filename:
            return
        try:
            save_code_file(filename, self.code, self.folder)
        except (ValueError, OSError) as error:
            messagebox.showerror('Recovery code was not saved', describe(error), parent=self)
            return
        self.status.set(f'Saved and verified\n{filename}')

    def buttonbox(self):
        box = ttk.Frame(self, padding=(20, 0, 20, 14))
        box.pack(fill='x')
        ttk.Button(box, text='Cancel', command=self.cancel).pack(side='left')
        ttk.Button(box, text='I saved it ? finish setup', command=self.ok).pack(side='right')
        self.bind('<Escape>', self.cancel)

    def apply(self):
        self.result = True


def confirm_pin(window, pin=None):
    if pin is None:
        pin = simpledialog.askstring('Set PIN', 'Choose 6 to 12 digits.', show='*', parent=window)
    if pin is None:
        return None
    if not pinlock.valid(pin):
        raise ValueError('Choose a PIN with 6 to 12 digits.')
    repeat = simpledialog.askstring('Confirm PIN', 'Enter your PIN again.', show='*', parent=window)
    if repeat is None:
        return None
    if pin != repeat:
        raise ValueError('PINs did not match.')
    return pin


def authenticate(window, expected_new=None, folder=None):
    if folder is None:
        folder = KEY_DIR
    while True:
        try:
            if expected_new:
                location.validate(folder, True)
            creating = master.setup_needed(folder)
            if expected_new is not None and creating != expected_new:
                messagebox.showerror('Key folder changed', 'Restart FileLocker and check the selected drive.', parent=window)
                return False
            if creating:
                password = simpledialog.askstring('Set up FileLocker',
                    'Choose a FileLocker PIN (6 to 12 digits) for this Windows account.\n'
                    'Use a unique PIN. Close older FileLocker windows first.\n\n'
                    'Alternatively, enter a passphrase of 16 or more characters.',
                    show='*', parent=window)
                if password is None:
                    return False
                if password.isdigit() and len(password) < 16:
                    pin = confirm_pin(window, password)
                    if pin is None:
                        return False
                    code = pinlock.generate()
                    if not RecoveryDialog(window, code, folder).result:
                        return False
                    if expected_new:
                        location.validate(folder, True)
                    pinlock.enroll(folder, pin, code)
                    messagebox.showinfo('PIN ready', 'Your keys are protected. Back up the entire key directory offline.',
                                        parent=window)
                    return True
                if len(password.strip()) < 16:
                    messagebox.showerror('Setup', 'Use at least 16 characters.', parent=window)
                    continue
                repeat = simpledialog.askstring('Confirm master passphrase',
                    'Enter the same passphrase again.\n\n'
                    'OK will protect existing and future keys in the key folder.\n'
                    'An encrypted key backup will be verified before conversion.\n'
                    'Keep the drive connected until setup finishes.', show='*', parent=window)
                if repeat is None:
                    return False
                if password != repeat:
                    messagebox.showerror('Setup', 'Passphrases did not match.', parent=window)
                    continue
            else:
                password = simpledialog.askstring('Unlock FileLocker',
                    'Enter your PIN, recovery code or master passphrase.', show='*', parent=window)
                if password is None:
                    return False
                if pinlock.valid(password):
                    if not (Path(folder) / pinlock.NAME).exists():
                        raise ValueError('No PIN found. Enter the recovery code or master passphrase.')
                    pinlock.unlock(folder, password)
                    return True
                if pinlock.is_code(password):
                    master.unlock(folder, password)
                    if messagebox.askyesno('Recovery successful', 'Set a new PIN for this Windows account?',
                                           parent=window):
                        pin = confirm_pin(window)
                        if pin is not None:
                            pinlock.enroll(folder, pin, password, create=False)
                    return True
            if expected_new:
                location.validate(folder, True)
            master.unlock(folder, password, create=creating)
            if creating:
                messagebox.showinfo('Keys protected', 'Setup complete. Back up the full key directory '
                                    'offline. The setup archive only covers keys present today.', parent=window)
            return True
        except (OSError, ValueError) as error:
            master.close()
            if not messagebox.askretrycancel('FileLocker locked', describe(error), parent=window):
                return False


def save_location(window):
    try:
        location.remember(KEY_DIR)
    except (ValueError, OSError):
        messagebox.showwarning('Location not saved', 'This folder is open for this session only. Select it again next time.', parent=window)


def main():
    global KEY_DIR
    window = tk.Tk()
    window.withdraw()
    try:
        selection = location.select(window)
        if selection is None:
            window.destroy()
            return
        KEY_DIR, new = selection
        if not authenticate(window, new):
            window.destroy()
            return
        save_location(window)
        App(window)
        window.deiconify()
        window.mainloop()
    finally:
        master.close()


if __name__ == '__main__':
    main()

