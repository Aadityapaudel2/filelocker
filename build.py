"""Build only the application modules, never operator data or key files."""
import os
from pathlib import Path
import tempfile
import zipfile

here = Path(__file__).resolve().parent
dest = here / 'release' / 'FileLocker.pyz'
modules = ['locker.py', 'vault.py', 'legacy.py', 'folders.py', 'saved.py', 'master.py', 'layout.py', 'pinlock.py', 'location.py']
entry = 'from locker import main\nmain()\n'

def build(src, target):
    with tempfile.TemporaryDirectory(dir=target.parent) as stage:
        tmp = Path(stage) / target.name
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr('__main__.py', entry)
            for name in modules:
                bundle.write(src / name, name)
        with zipfile.ZipFile(tmp) as bundle:
            if bundle.testzip() is not None:
                raise ValueError('Bad archive')
            for name in bundle.namelist():
                compile(bundle.read(name), name, 'exec')
        os.replace(tmp, target)
    print(target, target.stat().st_size)

if __name__ == '__main__':
    build(here / 'app', dest)
