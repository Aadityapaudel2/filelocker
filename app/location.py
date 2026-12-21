"""Remember only the location, per Windows user. Never initialize a missing store."""
import json
import os
from pathlib import Path
import tempfile
from tkinter import filedialog, messagebox
import master
import layout


def config():
    return Path(os.environ['LOCALAPPDATA']) / 'FileLocker' / 'location.json'


def directory(folder):
    folder = Path(folder)
    if not folder.is_absolute() or not folder.name or str(folder).startswith('\\\\'):
        raise ValueError('Choose a dedicated folder on a local or removable drive.')
    if not folder.is_dir() or folder.resolve(strict=True) != folder:
        raise ValueError('Key folder unavailable. Connect the drive or locate the original folder.')
    return folder


def validate(folder, new=False):
    folder = directory(folder)
    if new:
        if any(folder.iterdir()):
            raise ValueError('Folder contents changed. Select the folder again.')
    else:
        master.read_header(folder)
    return folder


def remember(folder):
    folder = validate(folder)
    target = config()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        stage = Path(tmp) / 'location.json'
        stage.write_text(json.dumps(str(folder)), encoding='utf8')
        os.replace(stage, target)


def select(window):
    path = config()
    if path.exists():
        try:
            return validate(json.loads(path.read_text(encoding='utf8'))), False
        except (OSError, ValueError, TypeError):
            if not messagebox.askokcancel('Key folder unavailable',
                    'Reconnect your key drive or locate the folder containing FileLocker.master.\n'
                    'Cancel closes FileLocker without making changes.', parent=window):
                return None
    return choose(window)


def resolve_choice(folder, window):
    folder = directory(folder)
    if os.path.lexists(folder / master.HEADER):
        return validate(folder), False
    if folder.name.casefold() in {kind.casefold() for kind in layout.KINDS} and os.path.lexists(folder.parent / master.HEADER):
        return validate(folder.parent), False
    entries = {item.name.casefold() for item in folder.iterdir()}
    if (entries.intersection({'filelocker.pin', 'saved-items.json', 'keys', 'recovery', 'backups'})
            or any(n.endswith(('.key', '.recovery')) or n.startswith(('filelocker-setup-', 'filelocker.master')) for n in entries)):
        raise ValueError('Key records found without FileLocker.master. Select the complete key folder or restore its matching backup.')
    if entries:
        child = folder / 'FileLocker Keys'
        if os.path.lexists(child):
            child = directory(child)
            if os.path.lexists(child / master.HEADER):
                return validate(child), False
            if any(child.iterdir()):
                raise ValueError('FileLocker Keys already contains files. Select the folder containing FileLocker.master.')
        if not messagebox.askyesno('Create key storage?',
                'Create a separate FileLocker Keys subfolder here? Existing files stay in place. Choose No to pick another folder.', parent=window):
            return None
        child.mkdir(exist_ok=True)
        folder = child
    elif not messagebox.askyesno('Create key storage?',
            'Set up a new key store in this empty folder? Choose No to pick another folder.', parent=window):
        return None
    return validate(folder, True), True


def choose(window):
    while True:
        try:
            folder = filedialog.askdirectory(parent=window, mustexist=True,
                title='Choose key storage - existing or new folder')
            if not folder:
                return None
            result = resolve_choice(folder, window)
            if result:
                return result
        except (OSError, ValueError) as error:
            message = str(error)
            if isinstance(error, OSError):
                message = ('Windows rejected the folder path (87). Choose a local or removable folder.'
                           if getattr(error, 'winerror', None) == 87 else 'Cannot access this folder. Check the drive and permissions.')
            messagebox.showerror('Choose another folder', message, parent=window)
