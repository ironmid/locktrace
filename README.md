# LockTrace

**Which process was locking that file?** LockTrace tells you, even after the lock is gone.

`EBUSY: resource busy or locked`. `EPERM: operation not permitted, rename`. *The process cannot
access the file because it is being used by another process.* By the time you open Process Explorer,
the culprit has let go. Put `locktrace run --` in front of the command instead:

```console
> locktrace run -- build.cmd

C:\app\dist\app.dll
  01:25:01.625  cmd.exe (pid 5996) could not open it: SHARING_VIOLATION, 2 times over 0.1ms
  held by powershell.exe (pid 23928), opened it 1.6s earlier, sharing read, not released yet

locktrace: 1 file lock conflict
```

Tools such as Process Explorer, handle.exe or PowerToys File Locksmith show who has a file open
*now*. LockTrace records file activity while your command runs, so it can say who had it open *when
it failed*, for how long, and when it was released.

## Install

Windows 10 or 11, 64-bit. Download `locktrace.exe` from the
[latest release](https://github.com/ironbabatekkral/locktrace/releases/latest) and put it in a
folder on your `PATH`. It is a single file with nothing else to install. It is not code-signed, so
SmartScreen may warn on first start.

Or build it with [Rust](https://rustup.rs):

```powershell
cargo install --git https://github.com/ironbabatekkral/locktrace
```

## Use

Windows only lets administrators trace file activity, so use an **elevated terminal**.

```powershell
locktrace run -- npm test                    # report locks the command runs into
locktrace run --all -- npm test              # ... and those of every other process
locktrace run --json locks.json -- npm test  # also write a JSON report

locktrace watch                              # whole machine, live, until Ctrl+C
locktrace watch --path C:\src\app            # only below this folder
locktrace watch --json                       # one JSON object per line
```

`run` starts your command elevated too. If that matters, keep `locktrace watch` open in an elevated
terminal and run the command in a normal one.

`run` prints its report to stderr and exits with the command's own exit code, so it can wrap a
step in CI. LockTrace's own failures exit with 125, an unknown command with 127.

## Reading the report

| Line | Meaning |
|---|---|
| `held by` | Had the file open with a share mode that can cause this failure, or blocked a rename. |
| `maybe held by` | Had the file open but allowed full sharing. The victim may have asked for exclusive access. |
| `in use by` | Not in the recording, usually because it opened the file earlier. Windows listed it as a user of the file right after the failure. |
| `the same process` | The program is blocking itself with a handle it has not closed. |
| `through ...` | A folder could not be renamed because this file inside it is open. |

`sharing read` means the holder allows others to read the file, but not to write or delete it.

## What it catches

- Opening or deleting a file someone else holds
- Replacing an open file, as in "write a temp file, then rename"
- Renaming a folder with open files inside
- Deleting a program that is running
- Files still waiting to be deleted (`DELETE_PENDING`)

## Limits

- Byte-range locks (`LockFileEx`, used by SQLite for example) are not reported.
- If a *folder* was opened before recording started, such as another terminal's current directory,
  the holder is reported as unknown. Windows can only look up the users of files.
- An `in use by` process is found moments after the failure, so a very short-lived holder from
  before the recording can be missed.
- Windows does not log the access a process asked for, only what it shared. That is why some
  holders are only a "maybe".

## How it works

LockTrace opens a real-time [ETW](https://learn.microsoft.com/windows/win32/etw/about-event-tracing)
session on the kernel's file and process providers. It follows every file from open to last close
and, when an operation fails, looks up who had that path open at that moment. For handles older
than the recording it asks the
[Restart Manager](https://learn.microsoft.com/windows/win32/rstmgr/about-restart-manager).
No driver, no service, no network access.

## Develop

```powershell
cargo test                              # no elevation needed
cargo test --test e2e -- --ignored      # real locks, elevated terminal
```

## License

[MIT](LICENSE)
