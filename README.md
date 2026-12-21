# FileLocker for Windows

A free Windows x64 utility from [NeohmLabs](https://neohmlabs.com/). Choose a file or folder once, then lock and unlock it from your saved list. You choose where the keys live.

**[Get FileLocker v1.0.0](https://github.com/Aadityapaudel2/filelocker/releases/tag/v1.0.0)** · [Setup and recovery](START-HERE.txt) · [Checksums](SHA256SUMS.txt)

Download **FileLocker-Windows-x64.zip** under Assets. Extract it and open FileLocker.exe. This build is unsigned. To compare the ZIP with the published SHA-256, run this in PowerShell in the download folder.

```powershell
Get-FileHash .\FileLocker-Windows-x64.zip -Algorithm SHA256
```

## Make the first lock a practice run

Use a disposable copy. **Locking can permanently remove originals.** Keep independent backups of your files and the entire key folder. Save your recovery code separately. Try unlocking the copy and opening it before you rely on the app. Press F1 for help.

This repository distributes the Windows build and documentation. GitHub’s automatic source archives contain the documentation only. The app has not had an independent security audit.

## Why it’s free

Our mission is to make mathematics easier to learn, especially for students who can’t afford a tutor. We study how AI solves problems and build tools that help teachers and students work through them together.

Feedback is welcome. Never post private files, keys, passwords or recovery codes in issues.
