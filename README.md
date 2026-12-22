# FileLocker

**Are you worried about AI agents looking through work you never meant them to see?**

**Do you want to secure your private files before handing over your computer?**

A deleted file can sometimes be restored from a backup. A private file that has been read, scanned, or quietly carried out in a log can never be unread.

FileLocker encrypts private files and folders locally on Windows. Keep the keys on a separate drive you can physically unplug. Once you’ve removed the readable original, closed FileLocker and disconnected the drive, an agent without the keys can’t read the contents of the locked archive.

**[See the nine screenshots](#your-first-lock-in-pictures)** · **[Download FileLocker for Windows x64](https://github.com/Aadityapaudel2/filelocker/releases/download/v1.0.1/FileLocker-Windows-x64.zip)** · [Release and checksums](https://github.com/Aadityapaudel2/filelocker/releases/tag/v1.0.1) · [Recovery guide](START-HERE.txt) · [Source](app/)

Free and open source under the [MIT License](LICENSE). Works offline. No FileLocker account required.

## Your first lock, in pictures

These are actual Windows app screens with disposable files. **Locking can permanently remove originals.** Keep a separate backup. Select a screenshot to see it full size.

### 1. Choose where the keys live

Extract the Windows ZIP and run FileLocker.exe. Pick an empty key folder outside the folder you’ll lock. A removable drive works. For this example, choose a passphrase of at least 16 characters and confirm it. If you choose a PIN instead, save the one-time recovery code separately. Never share it.

![FileLocker setup offers a PIN or a passphrase. The input is empty.](docs/01-setup.png)

### 2. Start with a copy

Make a practice folder with two disposable files. We called ours Family letters. Keep the originals backed up elsewhere. Under Saved items, click Add folder… and choose that practice folder. For one file, use Add file / archive… instead.

![The main window with Add folder beside the empty Saved items list.](docs/02-home.png)

### 3. Give yourself a way back

Select the Unlocked row. Tick Keep an encrypted recovery copy before locking. It uses space in the key folder. Close any open files, click Lock selected and check the paths. A single file is removed automatically after verification. Folders have one more decision.

![Family letters selected with the recovery checkbox on.](docs/03-ready.png)

### 4. Read this before you say Yes

FileLocker verified both files in the archive. Yes rechecks it and permanently removes the readable folder. No keeps both copies, so an agent could still read the original. We chose Yes for the disposable folder.

![The verification dialog asks whether to permanently remove the original folder.](docs/04-confirm.png)

### 5. Check the row, then take the keys offline

Locked beside Family letters is the status that matters. UNLOCKED at the top means you’re signed in. Back up the full key folder and the archive separately. Close the app and safely disconnect the key drive and backups before granting access.

![The saved folder says Locked and the progress bar is full.](docs/05-locked.png)

### 6. Bring the folder back

End the agent’s access. Reconnect your key drive, sign in, select the Locked row and click Unlock selected. It restores the original path and removes the archive after verification. Open the files and check them. They stay readable until you lock them again.

![Family letters is Unlocked again at the original path.](docs/06-unlocked.png)

### 7. Practice a rescue

Click Recover…, choose the saved version and click Restore to folder…. Pick a separate, empty folder outside the key folder. Open the restored files. The encrypted recovery copy stays available. A key alone cannot replace a deleted archive.

![Recovery dialog showing the test version of Family letters and Restore to folder.](docs/07-recover.png)

### 8. Get help offline

Press F1 or click Help. Start here walks you through a first lock. Use the Recovery and Keys & PIN tabs for a move to another computer. Bring the entire key folder, your archives and your passphrase or recovery code.

![The new Start here tab in FileLocker Help.](docs/08-help.png)

### 9. Before the next prompt

Use F1 → Agent safety. Give the agent a restricted workspace. Names, other copies and unlocked files may still be visible. An agent with write access can delete encrypted files. Keep independent offline backups. An agent controlling your account could capture credentials or change the software.

![Agent safety explains what an agent could still see or delete.](docs/09-safety.png)

## Same letter. Every byte.

We tested the v1.0.1 Python archive on Windows with two disposable examples. We closed and reopened the key store before unlocking, then used a separate recovery copy after the working archive was gone. Each result matched the original byte for byte.

**A letter.txt** · 36 bytes · SHA-256

```
before       0f22bf23002c4bc063ed24ad914d0b07e3d675375908542cee1269fd3756f9f2
unlocked     0f22bf23002c4bc063ed24ad914d0b07e3d675375908542cee1269fd3756f9f2
recovered    0f22bf23002c4bc063ed24ad914d0b07e3d675375908542cee1269fd3756f9f2
```

**Binary.bin** · 8,388,864 bytes · SHA-256

```
before       3b5013c594c83f64be0f38fb5a63c21f4e59141933c56b26d4dd2e480be6fddb
unlocked     3b5013c594c83f64be0f38fb5a63c21f4e59141933c56b26d4dd2e480be6fddb
recovered    3b5013c594c83f64be0f38fb5a63c21f4e59141933c56b26d4dd2e480be6fddb
```

Compare the readable file before locking and after restoring it. These checks cover the contents of the two examples. They say nothing about permissions or timestamps. [Try the walkthrough](https://neohmlabs.com/products/filelocker/#proof).

## A closed door still matters

### At home

You want help organizing ten years of photos. You might be happy to share the vacation pictures and want to keep the adoption paperwork private. Give the agent a working folder with just the photos you chose.

### At a company

An assistant preparing a sales presentation needs the product brief. Why should it be able to read payroll, an acquisition draft or the customer export next door?

Keep sensitive material out of the agent’s workspace. For approved local workflows, FileLocker can add encryption between sessions. Keep your organization’s access controls, retention rules and managed backups in place. Have your security team review the code before using it with regulated data.

### In a classroom or research lab

A tutor can help rewrite a worksheet without seeing the gradebook. A coding agent can fix a plotting script using sample data while the participant records stay locked.

## How much protection do you get?

| Situation | What to expect |
| --- | --- |
| An agent can read the locked archive but has no keys or credentials | The contents are encrypted. The archive’s name, size and location can still give things away. |
| The agent can reach another copy, an open document or an unlocked folder | That material can still be read. Locking one copy doesn’t recall anything already shared. |
| The archive gets deleted | If you saved a recovery copy beforehand, use **Recover → Restore to folder**. Practice restoring to an empty folder before you rely on it. |
| An agent controls your Windows session or can change the app | It may capture credentials or wait for you to unlock files. Use a separate restricted account or isolated environment for that work. |

FileLocker doesn’t monitor agents, approve their actions or guarantee secure erasure. It hasn’t had an independent security audit. **There’s no online password reset.** Keep the locked data, the full key folder and a separate way to sign in.

## Try it in five minutes

Download **FileLocker-Windows-x64.zip** from [Releases](https://github.com/Aadityapaudel2/filelocker/releases). The Windows executable is unsigned. Compare the ZIP’s SHA-256 with [the published checksum](SHA256SUMS.txt) before running it.

```powershell
Get-FileHash .\FileLocker-Windows-x64.zip -Algorithm SHA256
```

Extract the ZIP. Open **FileLocker.exe**. Put a copy of one ordinary file in a test folder. Lock it, unlock it, then open the restored file. Press **F1** for help. Read the [setup and recovery guide](START-HERE.txt) before moving to a new computer.

## Open it up

If we’re asking you to trust software with your private files, you should be able to see what it does.

- [File encryption and verification](app/vault.py) · [Folder handling](app/folders.py)
- [Key management](app/master.py) · [Windows PIN handling](app/pinlock.py)
- [Windows interface](app/locker.py) · [Tests](app/tests/) · [Build instructions](BUILD.md)

The original v1.0.0 tag contains release documentation. For the Windows source and tests, use the [main branch](https://github.com/Aadityapaudel2/filelocker/tree/main). Third-party components carry [their own notices](THIRD-PARTY.txt).

## Why NeohmLabs built this

We build AI tools for teaching and research. We want students to be able to ask for help with one homework problem without handing over everything else on the family computer.

You know which files you could download again in ten minutes. You also know which ones you’d spend the rest of your life wishing you could get back.

**You should get to draw that line before you press Enter.**

[NeohmLabs](https://neohmlabs.com/#mission) · [Report a bug using made-up data](https://github.com/Aadityapaudel2/filelocker/issues)

Please keep private files, keys, passphrases and recovery codes out of public issues.
