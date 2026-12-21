# Build FileLocker on Windows

Use a fresh checkout of main, Windows x64, and 64-bit Python 3.10 with Tcl/Tk installed. The commands below use PowerShell from the repository root. Use disposable test data.

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install cryptography==49.0.0 pyinstaller==6.18.0
Push-Location app
..\.venv\Scripts\python.exe -B -m unittest discover -s tests
..\.venv\Scripts\python.exe -B -m unittest discover -s tests -p check_window.py
Pop-Location
.\.venv\Scripts\python.exe -m PyInstaller FileLocker.spec
```

The standalone program is `dist\FileLocker.exe`. Run the window tests in a Windows desktop session. Tk may print a ThemeChanged warning during window teardown. Check the final test result and exit code.

For a smaller Python archive that requires Python, Tk and cryptography at runtime, use the same environment.

```powershell
New-Item -ItemType Directory -Force release | Out-Null
.\.venv\Scripts\python.exe build.py
.\.venv\Scripts\python.exe release\FileLocker.pyz
```

The archive builder replaces the previous build at that path. Keep keys, recovery copies and personal files outside the checkout. Never commit them.

The published checksums apply to the distributed v1.0.0 files. A local build can differ with the interpreter, package versions and build environment. No byte-for-byte reproducibility claim is made.
