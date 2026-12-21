# FileLocker

**You gave an AI agent permission to clean up your drive. Did you mean to give it permission to read your diary?**

> “I’m running out of space. Find the duplicates and clean things up.”

You meant the installers in Downloads. The agent finds two folders of family videos. Same names. Same sizes. One is on your PC. The other is on the drive you bought specifically so you’d have a second copy.

**To the agent, it’s a duplicate. To you, it’s the backup.**

Now imagine the cleanup went perfectly. Nothing went missing. Could the agent still have opened your tax return, a client contract or the letter you never sent?

If either question made you glance at a folder on your own computer, we built FileLocker for you.

**[Download FileLocker for Windows x64](https://github.com/Aadityapaudel2/filelocker/releases/download/v1.0.0/FileLocker-Windows-x64.zip)** · [Release and checksums](https://github.com/Aadityapaudel2/filelocker/releases/tag/v1.0.0) · [Recovery guide](START-HERE.txt) · [Source](app/)

Free and open source under the [MIT License](LICENSE). Works offline. No FileLocker account required.

## Before you give an agent the keyboard

FileLocker encrypts a file or a whole folder on your PC. You choose where the keys live. You can save the path once, then lock and unlock it from the same list.

Here’s how we’d use it for that cleanup.

1. **Back up the originals first.** Test FileLocker on a disposable copy. Locking can permanently remove the original.
2. **Choose a separate key drive.** Keep your passphrase and recovery code somewhere the agent can’t reach. Back up the entire key folder securely.
3. **Lock the private folder.** Tick the recovery option first if you want an extra encrypted copy in the key folder. Let verification finish. If you keep the original folder, it stays readable.
4. **Take the keys offline.** Close FileLocker and safely disconnect the key drive and your backup. Give the agent access only to the workspace it needs.
5. **When the work is done,** end the agent’s access before reconnecting the drive. Unlock what you need. Lock it again when you’re finished. Closing the app leaves unlocked files readable.

**An agent with write access can still delete an encrypted archive.** Encryption protects the contents while locked. A separate, disconnected backup gives you a way back if the archive disappears. A key alone can’t bring back a deleted file.

## What would you put behind the lock?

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
