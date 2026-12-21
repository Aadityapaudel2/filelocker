"""FileLocker storage layout. Only recognized records may be relocated."""
from pathlib import Path
import os
import re
import stat

KINDS = {
    'Keys': re.compile(r'[0-9a-f]{32}\.key', re.I),
    'Recovery': re.compile(r'[0-9a-f]{32}\.recovery', re.I),
    'Backups': re.compile(r'FileLocker-setup-[0-9a-f]{16}\.zip', re.I),
}


def directory(root, kind, create=False):
    root = Path(root)
    if kind not in KINDS or not root.is_dir():
        raise FileNotFoundError('Check the FileLocker key folder.')
    folder = root / kind
    if create:
        folder.mkdir(exist_ok=True)
    if os.path.lexists(folder):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or folder.is_symlink() or
                getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
                folder.resolve(strict=True).parent != root.resolve(strict=True)):
            raise ValueError(f'{kind} must be an ordinary folder in the key directory.')
    return folder


def records(root, kind):
    folder = directory(root, kind)
    entries = {}
    for parent in (Path(root), folder):
        if not parent.exists():
            continue
        for item in parent.iterdir():
            if not KINDS[kind].fullmatch(item.name):
                continue
            name = item.name.lower()
            if name in entries:
                raise ValueError(f'Duplicate {kind} record. Both copies kept. Check {item.name}.')
            entries[name] = item
    return list(entries.values())


def lookup(root, kind, name):
    if not KINDS[kind].fullmatch(name):
        raise ValueError('Invalid FileLocker record name.')
    dest = directory(root, kind) / name
    flat = Path(root) / name
    if os.path.lexists(flat):
        if os.path.lexists(dest):
            raise ValueError(f'Duplicate {kind} record. Both copies kept. Check {name}.')
        return flat
    return dest


def output(root, kind, name):
    path = lookup(root, kind, name)
    if os.path.lexists(path):
        raise FileExistsError(f'Existing {kind} record kept.')
    return directory(root, kind, create=True) / name


def organize(root):
    """Called only after authentication. Windows renames are same-volume, no overwrite."""
    root = Path(root)
    pending = []
    for kind in KINDS:
        for item in records(root, kind):
            if item.parent != root:
                continue
            info = item.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError(f'Cannot move linked record: {item.name}')
            pending.append((item, kind))
    for kind in KINDS:
        directory(root, kind, create=True)
    for item, kind in pending:
        target = directory(root, kind) / item.name
        if os.path.lexists(target):
            raise FileExistsError(f'Existing {kind} record kept.')
        item.rename(target)
