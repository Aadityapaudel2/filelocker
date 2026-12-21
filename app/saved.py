"""Explicit single-item bookmarks in the owner's key directory."""
from dataclasses import dataclass
from pathlib import Path
import json
import os

import folders
import vault as v


@dataclass(frozen=True)
class Item:
    path: Path
    folder: bool

    @property
    def archive(self):
        return self.path.with_name(self.path.name + ('.folder.locked' if self.folder else '.locked'))

    def state(self):
        plain, sealed = os.path.lexists(self.path), os.path.lexists(self.archive)
        if plain and sealed:
            return 'Both present'
        if not plain and not sealed:
            return 'Missing'
        if plain and self.path.is_dir() != self.folder:
            return 'Type changed'
        return 'Unlocked' if plain else 'Locked'

    def check(self, keys, state):
        if self.state() != state:
            raise ValueError('The saved path changed or has conflicting copies. Refresh the list.')
        current = self.archive if state == 'Locked' else self.path
        if current.resolve(strict=True) != current or current.is_relative_to(Path(keys).resolve()):
            raise ValueError('Use an ordinary local path outside the key store.')
        if state == 'Unlocked' and self.folder:
            folders.validate_root(current, Path(keys))
            return
        v.regular(current)
        magic, name, _, _ = v.inspect_file(current, keys)
        if state == 'Locked':
            if magic != (v.FOLDER if self.folder else v.V3) or name != self.path.name:
                raise ValueError('Archive does not match this saved name and type.')
        elif magic:
            raise ValueError('Choose the original path or a matching current archive.')

    def lock(self, keys, recovery=False, progress=v.QUIET):
        self.check(keys, 'Unlocked')
        lock = folders.lock_folder if self.folder else v.lock_file
        return lock(self.path, keys, recovery=recovery, progress=progress)

    def unlock(self, keys, progress=v.QUIET):
        self.check(keys, 'Locked')
        before = v.regular(self.archive)
        result = v.unlock_file(self.archive, keys, progress=progress)
        if self.folder and result == self.path:
            try:
                v.retire(self.archive, before)
            except (ValueError, OSError) as e:
                raise RuntimeError(f'Restored {result}. Archive also remains. Check both copies.') from e
        return result


def register(selected, folder, keys):
    path = Path(selected).absolute()
    if not folder:
        magic, name, _, _ = v.inspect_file(path, keys)
        if magic:
            item = Item(path.with_name(name), magic == v.FOLDER)
            if item.archive != path:
                raise ValueError('Use ordinary Unlock for renamed or legacy archives first.')
            item.check(keys, 'Locked')
            return item
    item = Item(path, folder)
    item.check(keys, 'Unlocked')
    return item


def read(keys):
    file = Path(keys) / 'saved-items.json'
    if not file.parent.is_dir():
        raise FileNotFoundError('Connect the key drive.')
    if not file.exists():
        return []
    v.regular(file)
    rows = json.loads(file.read_text(encoding='utf8'))
    result = []
    for name, folder in rows:
        path = Path(name)
        if not path.is_absolute() or not path.name or '..' in path.parts or type(folder) is not bool:
            raise ValueError('Invalid saved path.')
        result.append(Item(path, folder))
    return result


def remember(keys, item):
    items = read(keys)
    if item not in items:
        write(keys, items + [item])


def write(keys, items):
    file = Path(keys) / 'saved-items.json'
    with v.staging(file.parent) as (tmp, out):
        out.write(json.dumps([[str(i.path), i.folder] for i in items]).encode('utf8'))
        v.flush(out)
        os.replace(tmp, file)


def finish_folder(receipt, progress=v.QUIET):
    """Only after GUI confirmation. Never recurse through an unverified tree."""
    receipt.recheck(progress)
    root = receipt.source
    # Fail before removing any originals if Windows would refuse a read-only file.
    for name, (size, _) in receipt.records.items():
        if size is not None and not os.access(root / name, os.W_OK):
            raise PermissionError(f'Read-only file. Both copies kept: {root / name}')
    receipt.confirm_unchanged()
    v.read_key(receipt.keys, bytes.fromhex(receipt.expected[0]))
    try:
        for name, (size, stamp) in receipt.records.items():
            if size is None:
                continue
            path = root / name
            if path.resolve(strict=True) != path or v.stamp(v.regular(path)) != stamp:
                raise ValueError(f'Changed file: {path}')
            path.unlink()
        for name, (size, _) in reversed(receipt.records.items()):
            if size is None:
                path = root / name
                folders.directory(path)
                if path.resolve(strict=True) != path:
                    raise ValueError('Folder path changed.')
                path.rmdir()
        root.rmdir()
    except (OSError, ValueError) as e:
        raise RuntimeError(f'Cleanup stopped. Some originals may remain. Keep {receipt.target} '
                           f'and use ordinary Unlock to restore to an empty location.\n{e}') from e
    return receipt.target
